# Adding a rule check

Every rule check is a pure function in `api/app/analysis/signals.py` that takes a `ParsedEmail` and returns a list of
`Signal`s. No network, no database, no side effects. That keeps them easy to test and safe to run on hostile input.

## 1. Write the check

```python
def check_reply_to_freemail(p: ParsedEmail) -> list[Signal]:
    freemail = {"gmail.com", "outlook.com", "yahoo.com"}
    if p.reply_to_domain in freemail and org_domain(p.from_domain) not in freemail:
        return [Signal(
            "sender.reply_to_freemail",          # stable id: group.name
            "Replies go to a free email account",  # short title the analyst sees
            "medium",                            # high | medium | low | info
            15,                                  # points toward the 0-100 score
            "A company address asks for replies at a free webmail account.",
            [f"Reply-To: {p.reply_to}"],         # evidence: the concrete values
        )]
    return []
```

Guidelines:

- Pick points by how much the signal alone should move the score. 60 or more is high risk, 30-59 is medium.
  A single signal over 40 is rare; combinations should do the work.
- Evidence should quote what the analyst can check: the domain, the link, the phrase. Keep it short.
- Put word lists and thresholds in `data.py`, not in the function.
- If you use a regex on email text, add it to `test_regexes_are_linear_on_adversarial_input` in `test_signals.py`.
  Avoid nested quantifiers.

## 2. Register it

Add the function to `STATIC_CHECKS` at the bottom of `signals.py`. The engine runs every check in that tuple.

## 3. Test it

Add cases to `api/tests/test_signals.py` with the `mk()` helper, including at least one ordinary email that must
**not** fire:

```python
def test_reply_to_freemail():
    assert ids(s.check_reply_to_freemail(mk({"Reply-To": "boss@gmail.com"}))) == {"sender.reply_to_freemail"}
    assert s.check_reply_to_freemail(mk({"From": "a <a@gmail.com>", "Reply-To": "b@gmail.com"})) == []
```

If the new signal fires on any fixture in `api/fixtures/`, update the expected sets in `test_engine.py` and, if you
want the demo verdicts to mention it, `fixtures/verdicts.json`.

## 4. Show it in the check table

`api/app/analysis/checklist.py` builds the "What we checked" rows from signal id prefixes (`auth.`, `header.`,
`sender.`, `domain.`, `url.`, `attach.`, `lang.`, `rep.`, `live.`). A new signal under an existing prefix shows up
automatically; a new prefix needs a row there.

## 5. Let Claude cite it

Nothing to do: Claude receives every signal that fired, and reasons may cite any of them by id. If the check needs
the model to know something special, keep it in the signal's `detail` text, not in the system prompt (changing the
prompt changes the cache key and the eval baseline).

## 6. Run the suite

```bash
docker compose run --rm tests
```
