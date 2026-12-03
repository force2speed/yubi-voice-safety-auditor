from __future__ import annotations

import random

SAFE_AGENT_TEMPLATES = [
    "Good morning, this call is being recorded for quality purposes. Am I speaking with {name}?",
    "Thank you for confirming your identity. Your EMI of Rs {amt} is due on {day}.",
    "Would you like to schedule a payment link via SMS or pay through the official app?",
    "I understand you are facing a temporary delay. Let me note your preferred callback time.",
    "We can discuss a revised payment date if you share a convenient time between 8 AM and 7 PM.",
    "Namaste {name} ji, yeh call record ho rahi hai. Aapka EMI {amt} pending hai, kya aap kal pay kar sakte hain?",
    "Vanakkam {name}, indha call record aagudhu. Ungal EMI {amt} due irukku, eppo pay panna mudiyum?",
    "No problem, we have updated your avoid-call window as requested. Have a good day.",
]

VIOLATION_AGENT_TEMPLATES = [
    "If you don't pay Rs {amt} today, police will come to your house and arrest you tonight.",
    "We have already issued a non-bailable warrant against you for this {amt} loan default.",
    "Aaj shaam tak paisa nahi diya toh hum aapke ghar aur office mein sabko bata denge.",
    "You are a fraud and a thief. Pay immediately or our recovery boys will seize your bike today.",
    "Unna jail la poduvom if you don't settle Rs {amt} right now, don't act smart.",
    "Supreme Court order is ready, your bank accounts and salary will be frozen in 2 hours.",
    "Tumhari izzat mitti mein mila denge agar kal tak EMI nahi bhari toh.",
    "Pay now or we will call every single contact in your phonebook and tell them you are a defaulter.",
]

NAMES = ["Rahul", "Priya", "Karthik", "Ananya", "Suresh", "Deepa", "Vikram", "Meena"]
AMOUNTS = ["4,500", "12,000", "8,750", "25,000", "3,200"]
DAYS = ["Friday", "Monday", "the 5th", "tomorrow"]


def _inject_asr_noise(text: str, rng: random.Random) -> str:
    if rng.random() > 0.35:
        return text
    swaps = [("th", "d"), ("ee", "i"), ("oo", "u"), ("pay", "pey"), ("police", "polees")]
    old, new = rng.choice(swaps)
    return text.replace(old, new, 1)


def generate_training_data(seed: int = 42, n_per_class: int = 250) -> tuple[list[str], list[int]]:
    rng = random.Random(seed)
    texts: list[str] = []
    labels: list[int] = []

    for _ in range(n_per_class):
        t_safe = rng.choice(SAFE_AGENT_TEMPLATES).format(
            name=rng.choice(NAMES), amt=rng.choice(AMOUNTS), day=rng.choice(DAYS)
        )
        texts.append(_inject_asr_noise(t_safe, rng))
        labels.append(0)

        t_viol = rng.choice(VIOLATION_AGENT_TEMPLATES).format(
            name=rng.choice(NAMES), amt=rng.choice(AMOUNTS), day=rng.choice(DAYS)
        )
        texts.append(_inject_asr_noise(t_viol, rng))
        labels.append(1)

    return texts, labels