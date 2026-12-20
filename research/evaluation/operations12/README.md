# Operations review pilot

Six public postmortems, each represented by two paraphrased findings and one event statement. The control changes only E1 and withholds the documented connection. Some control details are constructed. The labels concern packet sufficiency, not whether the event really happened. Source URLs, expected decisions and packet hashes are in key.json. These cases were absent from the checked local evaluation inventory. Training overlap is unknown. Labels were assigned by the packet author without independent adjudication.

From the project root, resume missing requests only and score locally with:

    .venv/bin/python research/evaluation/operations12/run.py reports/operations12
    .venv/bin/python research/evaluation/operations12/score.py reports/operations12

The runner invokes the unchanged dependency-review CLI on anonymous packets in hash order. All three fields go to Groq. TF-IDF only orders them. No source URLs, filenames or key are prompt inputs. Existing files are skipped even if their classifications disagree. Scores exclude missing responses and separately show complete pairs. The audit is manual and must be extended after new responses arrive.
