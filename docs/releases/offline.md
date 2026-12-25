# Offline evidence exercise · 0.1.0

Extract the offline ZIP. Open the directory that contains `benchmarks`, `config` and `fixtures`. Use Node.js 24. No package installation, server or credentials are required.

Read the [analyst brief](../analyst-brief.md). Run one command at a time and write down the evidence and the next question before advancing.

~~~sh
node benchmarks/web/inspect.js edge
node benchmarks/web/inspect.js cloud
node benchmarks/web/inspect.js trace
node benchmarks/web/inspect.js trace 3 4
~~~

For each case, decide what the edge allowed, what the application attempted and whether the service recorded the same operation. Account for receipt time. Record the missing evidence needed to establish delivery to a client. The offline tool shows fictional observations. Grading keys, computed decisions and the browser application are separate.
