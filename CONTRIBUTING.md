# Contributing

Bug reports and pull requests are welcome.

## Ground rules

* Keep the code simple, short and readable.
* Tests must pass before and after a change:
  `python -m unittest discover -s tests`
* Python 3.10+, standard library only. No new dependencies.
* Unknown protocol fields keep their offset names (`f_70`); document what
  you learn in docs/PROTOCOL.md instead of inventing names.
