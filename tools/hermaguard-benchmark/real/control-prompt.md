You are reviewing a code change. The folder `repo/` holds the code after the
change (its history is only the state before and after), `change.diff` is the
change and `task.txt` is the author's description. Find the real defects in this
change. You may read any file and run commands. Do not use the network.

Reply with only this JSON:

{"findings": [{"file": "path relative to repo/", "line": 0, "symbol": "function or name",
               "severity": "CRITICAL|HIGH|MEDIUM|LOW",
               "trigger_condition": "what goes wrong and when", "consequence": "what it does"}],
 "checks_completed": ["what you actually checked"],
 "status": "complete, or failed if you could not read the change or run commands"}
