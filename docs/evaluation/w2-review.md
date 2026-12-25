# Review a fictional handoff

Can you spare ten minutes to review the investigation screen? Analysts, instructors and students are welcome. Please try this before reading the answer guide. Tell us if you have seen the cases before. This is an informal usability check, separate from the timed study.

Participation is optional. You can skip questions or stop at any time. Use only the fictional lab evidence. Keep your draft local. If a facilitator is present, agree on consent, access, deletion and withdrawal before sharing any responses. Do not include names, employer information, credentials, exports, screenshots or real incident details.

## Prepare the lab

Use a local checkout with Docker Desktop running Linux containers and Python installed. Run these commands from the repository root. The setup command creates local accounts on first use. Keep their credentials private.

~~~sh
python scripts/setup_lab.py
docker compose up --build -d web
docker compose --profile tools build importer
python scripts/demo_reviews.py
python scripts/demo_followup.py
~~~

Enter the local north password at each prompt. These commands add fictional deliveries to the north workspace. Sign in as `north` at [the local lab](http://127.0.0.1:8080/) or your configured port. Use **Search loaded cases**. Load more cases first if necessary.

## Take the next shift

1. Find `569fc6a8` and open **SDK attempt**. Select 10:08 UTC on 4 January 2027. Write a three-sentence handoff. What can you establish, what is still uncertain and which records would you request next? Cite the fields that led you there.
2. Find `098ca945` and open **SDK attempt**. This case opens on the latest update. Select 10:08 UTC under **Saved cutoff** and write down what you could conclude then. Choose **Reset to latest**. At 10:09, what changed? What would you tell your colleague now?
3. Return to 10:08. Which part of the display, if any, could cause you to close an investigation too early? What did you expect the check marks to do?

## Send feedback

Please tell the facilitator where you hesitated and which detail guided your decision. Without a facilitator, you can optionally [report a wording or navigation issue](https://github.com/lamezati-sudo/Cyber-Analyst/issues/new) using just the public bundle prefix, cutoff, confusing label and suggested wording. GitHub issues and your account name are public. Keep handoffs and individual study responses out of issues. No results are collected automatically.
