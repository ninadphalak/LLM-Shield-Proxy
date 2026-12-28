"""The request texts: the short scorecard texts, and synthetic English prose of a given length.

Every text is made from a fixed seed, so each run sends the same ones. No prose text repeats
within a run. All names and facts are invented.
"""

import os
import random
import sys

FIRST = "Anna Marcus Priya Tomas Helen Kofi Laura Daniel Mei Oscar Fatima Peter Ines Victor Amara Simon".split()
LAST = "Bergmann Okafor Lindqvist Moreau Sharma Castillo Whitfield Novak Tanaka Ferreira Hughes Petrov".split()
CITIES = "Leeds Porto Denver Osaka Lyon Tampere Austin Krakow Perth Quito".split()
MONTHS = "January February March April May June July September October November".split()
THINGS = (
    "the quarterly budget|the new warehouse|the hiring plan|the supplier contract|the training course|"
    "the customer survey|the insurance renewal|the website redesign|the annual audit|the delivery schedule"
).split("|")
NAMED = (
    "{name} asked whether {thing} could be finished before the end of {month}.",
    "I spoke with {name} on the phone, and we agreed to look at {thing} again next week.",
    "According to {name}, the office in {city} has already started work on {thing}.",
    "Please make sure that {name} sees the draft before it goes to the rest of the team.",
    "{name} will be travelling to {city} in {month} and can answer questions there.",
    "The notes from the last meeting were written by {name} and need one more careful read.",
)
PLAIN = (
    "The first version of {thing} took longer than we expected, mostly because the figures arrived late.",
    "We counted {n} open questions about {thing}, and most of them have a simple answer.",
    "Nobody was sure who should decide, so the discussion went on for most of the afternoon.",
    "The weather in {city} delayed two of the trucks, but everything was unloaded by the evening.",
    "It would help to have a short summary that people can read in a few minutes.",
    "Last {month} the same problem came up, and it was solved by changing the order of the steps.",
    "The cost went up by {n} percent compared with the plan, which is still within the limit we set.",
    "Several customers said that the instructions were clear but that the form was too long.",
    "If the numbers hold for another month, we can close this part of the work and move on.",
    "There are {n} people on the list, and about half of them have replied so far.",
    "The room was too small for the whole group, so some of us joined from the office in {city}.",
    "A second look at {thing} showed that two of the assumptions were no longer true.",
    "The old process depends on a spreadsheet that only a few people know how to update.",
    "We should write down what we learned while it is still fresh, even if the result is not perfect.",
    "The next review is planned for {month}, and the agenda will be sent out a week before.",
    "Most of the delay came from waiting for answers, not from the work itself.",
    "The team in {city} prefers to test the change with a small group before everyone uses it.",
    "Prices for paper and packaging have been stable since {month}, so the estimate should still be right.",
    "Someone suggested that we split {thing} into smaller parts and finish them one at a time.",
    "The answer depends on how many orders come in during the first {n} days of the month.",
)
NAMES_IN = {300: 1, 4000: 5, 16000: 8}  # sentences with a name, one name each


def prose(length, count, seed):
    """`count` texts of about `length` characters (at most `length`, whole sentences)."""
    made = []
    for number in range(count):
        rng = random.Random(f"{seed}/{length}/{number}")

        def sentence(kind, rng=rng):
            return rng.choice(kind).format(
                name=f"{rng.choice(FIRST)} {rng.choice(LAST)}",
                city=rng.choice(CITIES),
                month=rng.choice(MONTHS),
                thing=rng.choice(THINGS),
                n=rng.randint(3, 48),
            )

        parts = [sentence(NAMED) for _ in range(NAMES_IN[length])]
        size = sum(len(part) + 1 for part in parts)
        order = []
        while True:
            order = order or rng.sample(PLAIN, len(PLAIN))  # every sentence once before one comes again
            more = sentence([order.pop()])
            if size + len(more) > length:
                break
            parts.append(more)
            size += len(more) + 1
        rng.shuffle(parts)
        made.append(" ".join(parts))
    return made


def scorecard():
    """The texts of the committed benchmark with several workers."""
    here = os.path.dirname(os.path.abspath(__file__))
    for folder in ("/src/benchmarks/scorecard", os.path.join(here, "../../scorecard")):
        if os.path.isdir(folder):
            sys.path.insert(0, folder)
            break
    import scorecard_corpus

    return [record.text for record in scorecard_corpus.build()]


if __name__ == "__main__":
    for name, texts in [("scorecard", scorecard())] + [(str(size), prose(size, 200, "run")) for size in NAMES_IN]:
        sizes = [len(text) for text in texts]
        print(name, "texts", len(texts), "different", len(set(texts)), "characters: mean", sum(sizes) // len(sizes))
        print("  shortest", min(sizes), "longest", max(sizes))
