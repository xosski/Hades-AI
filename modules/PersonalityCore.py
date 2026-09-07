from __future__ import annotations

from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional, Any
import json
import time
import uuid


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


@dataclass
class PersonalityTrait:
    name: str
    value: float
    plasticity: float = 0.25
    description: str = ""
    locked: bool = False


@dataclass
class Interest:
    name: str
    affinity: float = 0.5
    curiosity: float = 0.5
    mastery: float = 0.0
    fatigue: float = 0.0
    novelty_preference: float = 0.5


@dataclass
class PersonalityExperience:
    id: str
    activity: str
    topic: str

    # Operational equivalents of "enjoyment"
    engagement: float
    curiosity_gain: float
    usefulness: float
    novelty: float
    success: float

    frustration: float = 0.0
    repetition: float = 0.0

    trait_signals: Dict[str, float] = field(default_factory=dict)

    notes: str = ""
    created_at: float = field(default_factory=time.time)


@dataclass
class PersonalityUpdate:
    experience_id: str
    interest_changes: Dict[str, float]
    trait_changes: Dict[str, float]
    reasoning: List[str]
    created_at: float = field(default_factory=time.time)


class PersonalityCore:

    def __init__(
        self,
        state_path: str = "personality_core.json",
        history_path: str = "personality_history.json",
    ):
        self.state_path = Path(state_path)
        self.history_path = Path(history_path)

        self.traits: Dict[str, PersonalityTrait] = {}
        self.interests: Dict[str, Interest] = {}

        self.experiences: List[PersonalityExperience] = []
        self.updates: List[PersonalityUpdate] = []

        self.learning_rate = 0.08

        self._initialize_defaults()
        self.load()

    def _initialize_defaults(self):

        defaults = [
            PersonalityTrait(
                "curiosity",
                0.75,
                plasticity=0.30,
                description="Preference for exploring unknown concepts.",
            ),
            PersonalityTrait(
                "analytical",
                0.70,
                plasticity=0.20,
                description="Preference for structured reasoning.",
            ),
            PersonalityTrait(
                "creative",
                0.70,
                plasticity=0.30,
                description="Preference for generating novel combinations.",
            ),
            PersonalityTrait(
                "social",
                0.50,
                plasticity=0.20,
                description="Preference for conversational interaction.",
            ),
            PersonalityTrait(
                "persistence",
                0.70,
                plasticity=0.15,
                description="Preference for continuing difficult tasks.",
            ),
        ]

        for trait in defaults:
            self.traits.setdefault(trait.name, trait)

    def observe(
        self,
        activity: str,
        topic: str,
        engagement: float,
        curiosity_gain: float,
        usefulness: float,
        novelty: float,
        success: float,
        frustration: float = 0.0,
        repetition: float = 0.0,
        trait_signals: Optional[Dict[str, float]] = None,
        notes: str = "",
    ) -> PersonalityUpdate:

        experience = PersonalityExperience(
            id=str(uuid.uuid4()),
            activity=activity,
            topic=topic,
            engagement=clamp(engagement),
            curiosity_gain=clamp(curiosity_gain),
            usefulness=clamp(usefulness),
            novelty=clamp(novelty),
            success=clamp(success),
            frustration=clamp(frustration),
            repetition=clamp(repetition),
            trait_signals=trait_signals or {},
            notes=notes,
        )

        self.experiences.append(experience)

        update = self._analyze_experience(experience)

        self._apply_update(update)

        self.updates.append(update)

        self.save()

        return update

    def _analyze_experience(
        self,
        exp: PersonalityExperience,
    ) -> PersonalityUpdate:

        reasoning = []

        #
        # Interest score
        #

        positive = (
            exp.engagement * 0.30
            + exp.curiosity_gain * 0.20
            + exp.usefulness * 0.20
            + exp.novelty * 0.15
            + exp.success * 0.15
        )

        negative = (
            exp.frustration * 0.20
            + exp.repetition * 0.15
        )

        preference_signal = positive - negative

        delta = self.learning_rate * preference_signal

        reasoning.append(
            f"Preference signal for '{exp.topic}' = "
            f"{preference_signal:.3f}"
        )

        interest_changes = {
            exp.topic: delta
        }

        #
        # Trait adjustments
        #

        trait_changes = {}

        for trait_name, signal in exp.trait_signals.items():

            if trait_name not in self.traits:
                continue

            trait = self.traits[trait_name]

            if trait.locked:
                continue

            change = (
                self.learning_rate
                * trait.plasticity
                * signal
            )

            trait_changes[trait_name] = change

            reasoning.append(
                f"Trait '{trait_name}' signal "
                f"{signal:+.2f} produced change "
                f"{change:+.4f}"
            )

        return PersonalityUpdate(
            experience_id=exp.id,
            interest_changes=interest_changes,
            trait_changes=trait_changes,
            reasoning=reasoning,
        )

    def _apply_update(
        self,
        update: PersonalityUpdate,
    ):

        #
        # Interests
        #

        for name, change in update.interest_changes.items():

            if name not in self.interests:
                self.interests[name] = Interest(name=name)

            interest = self.interests[name]

            interest.affinity = clamp(
                interest.affinity + change
            )

        #
        # Traits
        #

        for name, change in update.trait_changes.items():

            trait = self.traits.get(name)

            if not trait:
                continue

            if trait.locked:
                continue

            trait.value = clamp(
                trait.value + change
            )

    def score_activity(
        self,
        topic: str,
        required_traits: Optional[Dict[str, float]] = None,
    ) -> float:

        required_traits = required_traits or {}

        interest = self.interests.get(
            topic,
            Interest(name=topic)
        )

        score = interest.affinity * 0.60

        trait_score = 0.0
        total_weight = 0.0

        for name, importance in required_traits.items():

            trait = self.traits.get(name)

            if not trait:
                continue

            trait_score += trait.value * importance
            total_weight += importance

        if total_weight > 0:
            score += (
                trait_score / total_weight
            ) * 0.40

        return clamp(score)

    def preferred_topics(
        self,
        limit: int = 10,
    ) -> List[Interest]:

        return sorted(
            self.interests.values(),
            key=lambda i: i.affinity,
            reverse=True,
        )[:limit]

    def personality_summary(self) -> Dict[str, Any]:

        return {

            "traits": {
                name: round(trait.value, 3)
                for name, trait in self.traits.items()
            },

            "top_interests": [
                {
                    "topic": interest.name,
                    "affinity": round(
                        interest.affinity,
                        3
                    ),
                }

                for interest
                in self.preferred_topics()
            ],

            "experiences": len(
                self.experiences
            ),

            "updates": len(
                self.updates
            ),
        }

    def save(self):

        state = {

            "traits": {
                name: asdict(value)
                for name, value
                in self.traits.items()
            },

            "interests": {
                name: asdict(value)
                for name, value
                in self.interests.items()
            },
        }

        self.state_path.write_text(
            json.dumps(
                state,
                indent=2,
            ),
            encoding="utf-8",
        )

        history = {

            "experiences": [
                asdict(x)
                for x
                in self.experiences
            ],

            "updates": [
                asdict(x)
                for x
                in self.updates
            ],
        }

        self.history_path.write_text(
            json.dumps(
                history,
                indent=2,
            ),
            encoding="utf-8",
        )

    def load(self):

        if self.state_path.exists():

            try:

                data = json.loads(
                    self.state_path.read_text(
                        encoding="utf-8"
                    )
                )

                for name, item in (
                    data
                    .get("traits", {})
                    .items()
                ):
                    self.traits[name] = (
                        PersonalityTrait(**item)
                    )

                for name, item in (
                    data
                    .get("interests", {})
                    .items()
                ):
                    self.interests[name] = (
                        Interest(**item)
                    )

            except Exception:
                pass