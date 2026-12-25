# Benchmark archive · 0.1.0

Extract the benchmark ZIP into a new folder. From the directory containing `compose.yaml`, use Python 3.14 and Docker Compose with Linux containers. The first build needs registry access. No cloud account or host Python packages are required.

~~~sh
python scripts/setup_lab.py
python scripts/score.py --check
python scripts/benchmark.py --check
python scripts/benchmark.py --check
~~~

On branches with the [identity exercise](https://github.com/lamezati-sudo/Cyber-Analyst/blob/main/docs/runbooks/cloud-identity.md), run `python -m benchmarks.identity.score` separately from the extracted root for P01–P09. This offline scorer uses only Python. The full repository contains the identity runbook.

Branches with the endpoint exercise include `python -m benchmarks.endpoint.score` for P14. It compares the two investigations against the independent cloud decision and checks the published [handoff](../evaluation/endpoint-handoff.md).

Run `python -m benchmarks.detection.demo` for the approved export and `python -m benchmarks.detection.score` for the P01–P18 offline checks. The complete P15 check uses the API and browser in the [full repository](https://github.com/lamezati-sudo/Cyber-Analyst/blob/main/docs/runbooks/detections.md).

Each invocation of the Docker checks creates and tears down an isolated test project. Expect ten passing fixed cases, then the same run ID twice. The [observations](../evaluation/results.json) exclude timings. See the [methods](../evaluation/results.md) and [timings](../evaluation/timings.json). The benchmark ZIP contains grading keys. Keep it separate from participant materials.

The [full repository](https://github.com/lamezati-sudo/Cyber-Analyst) includes the browser, Git-based candidate check, reviewer kit and supporting documentation referenced by the methods. The benchmark archive is for the two check commands above. The lab and benchmark use fictional data only.
