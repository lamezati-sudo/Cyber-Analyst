# Reviewer guide · NovaBank Lab

Use the [analyst brief](analyst-brief.md) for discovery interviews. Keep the [matched evaluation sessions](evaluation/review.md) separate from these conversations. The [first technical evaluation](evaluation/results.md#independent-technical-exercise) used the reserved automated case.

## Discovery interviews

Aim for five voluntary conversations with incident responders, SOC analysts or instructors. Allow about 15 minutes each. Explain that this is a fictional lab and ask for permission to take anonymous notes. A reviewer can skip any question. Use the following prompts without asking for workplace logs, names, screenshots, customer information or details of real incidents.

1. Thinking about the fictional portal, which piece of evidence would be hardest to obtain and who would usually control it?
2. How would you currently connect a web request to a cloud operation? Which identifiers would you trust and why?
3. What might lead someone to attribute the wrong read to this request? What would change your mind?
4. What would the next analyst need in a handoff to check your conclusion without repeating the investigation?
5. Could a team in your setting export the required fields for local analysis? Which restrictions or preparation costs might lead you to prefer another workflow?

Ask the reviewer to explain their reasoning in their own words. Avoid offering the expected decision. For a comprehension check, compare two practice cases at the cloud checkpoint and again after the trace arrives. Ask what remains uncertain about delivery to a client.

## Feedback log

**Initial status** · 0 of 5 human conversations recorded. External validation is pending. Continue with synthetic scenarios while volunteers are unavailable. Automated reviews and model-generated scenarios count separately from human feedback.

Record one anonymous row per consenting participant. Use a coarse role category and omit any identifying details. Do not put raw notes in Git. Publish only consented, aggregated findings. Remove any inadvertently supplied sensitive information before retaining a summary.

| Participant code | Role group | Prompt number | Observed difficulty or disagreement | Proposed change | Follow-up check |
|---|---|---|---|---|---|
| | | | | | |

### Open assumptions

| Assumption to test | Evidence that would change the plan | Response |
|---|---|---|
| Analysts can get an authoritative gateway mapping and an SDK request ID. | Reviewers can access only an edge log and a cloud event. | Keep the link unresolved and prioritize a clear request for missing evidence. |
| The route owner can document expected behavior across deployments. | Two active builds have different behavior or exceptions. | Version the route policy and surface missing policy history. |
| A local review is feasible. | Export restrictions or preparation effort prevent practical use. | Evaluate an in-place workflow or limit the release to teaching. |
| A revised handoff saves work for the next analyst. | Reviewers still repeat every check or miss withdrawals. | Rework evidence citations and compare handoff accuracy and time again. |

## Reserved exercise for week 14

Reserve one independent synthetic scenario for a blind test. Record the author category as human or automated. Never include the held-out contents in the application, public demo, routine tests or benchmark tuning. A case prepared by an independent automated author is a technical test only.

### Author packet

Give the author only copies of the following inputs and the author instructions below. Supply a separate folder so the author need not open the repository, review prior cases or see the answer files.

- [Event schema](../schemas/v1/event.schema.json)
- [Manifest schema](../schemas/v1/manifest.schema.json)
- [Fictional service policy](../config/lab-policy.json)

**Author instructions.** Create a new fictional portal investigation that tests whether a cloud operation can be attributed to a specific request. Use fresh opaque IDs, synthetic timestamps and policy-compatible service records. Include realistic ambiguity and specify evidence availability. Keep conclusions, hidden truth, labels and scoring instructions out of the input files, filenames and manifest. Prepare a separate private assessment of what an analyst could establish at each cutoff, the evidence required and the claims the data cannot support. Document any dependency on a field absent from the schema.

### Evaluation handoff

1. Keep the reserved case and assessment separate from development inputs. Record only the reservation, schema version, author category and release condition in the development log. Avoid exposing hints about the case.
2. Before revealing the inputs in week 14, freeze the candidate commit, policy, schema and evaluation rules. Record any changes needed for compatibility without inspecting the expected conclusions.
3. Provide only the inputs and policy to evaluators. Ask for a handoff at each cutoff with citations, unresolved questions and a next check. Capture the first run and any failures before revealing the assessment.
4. Compare the handoff with the independent assessment. Record correct links, unsupported links, missed evidence, unresolved outcomes and any disputed assessment. Report the sample size. Keep first-run results when discussing improvements.
5. After disclosure, classify the exercise as a regression case if used in development. Reserve a new unseen scenario for the next blind evaluation.
