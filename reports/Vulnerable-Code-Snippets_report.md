# ShadowProbe Report: https://github.com/snoopysecurity/Vulnerable-Code-Snippets

## Summary

- Local path: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets`
- Total findings: 10
- Critical: 7
- High: 2
- Medium: 1
- Low: 0

## Findings

### start_process_with_a_shell (bandit:B605)

- Severity: HIGH
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/Command Injection/tainted.py:9`
- Message: Starting a process with a shell, possible injection detected, security issue.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
1: import os
2: from flask import Flask, request
3: app = Flask(__name__)
4: 
5: # curl -X GET "http://localhost:5000/tainted7/touch%20HELLO"
6: @app.route("/tainted7/<something>")
7: def test_sources_7(something):
8:     
9:     os.system(request.remote_addr) 
10: 
11:     return "foo"
12: 
13: if __name__ == "__main__":
14: 	app.run(debug=True)
```

### flask_debug_true (bandit:B201)

- Severity: HIGH
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/Command Injection/tainted.py:14`
- Message: A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
6: @app.route("/tainted7/<something>")
7: def test_sources_7(something):
8:     
9:     os.system(request.remote_addr) 
10: 
11:     return "foo"
12: 
13: if __name__ == "__main__":
14: 	app.run(debug=True)
```

### rules.shadowprobe-php-file-include (semgrep:rules.shadowprobe-php-file-include)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/File Inclusion/lfi1.php:11`
- Message: File include uses attacker-controlled input.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
3: <!-- from https://pentesterlab.com/exercises/php_include_and_post_exploitation/course -->
4: <?php hint("will include the arg specified in the GET parameter \"page\""); ?>
5: 
6: <form action="/LFI-1/index.php" method="GET">
7:     <input type="text" name="page">
8: </form>
9: 
10: <?php
11: include($_GET["page"]);
12: ?>
```

### rules.shadowprobe-php-file-include (semgrep:rules.shadowprobe-php-file-include)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/File Inclusion/lfi11.php:11`
- Message: File include uses attacker-controlled input.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
3: 
4: <?php hint("not everything you need to play with is in a text field"); ?>
5: 
6: <form action="/LFI-11/index.php" method="POST">
7:     <input type="text" name="file">
8:     <input type="hidden" name="style" name="stylepath">
9: </form>
10: 
11: <?php include($_POST['stylepath']); ?>
```

### rules.shadowprobe-php-file-include (semgrep:rules.shadowprobe-php-file-include)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/File Inclusion/lfi12.php:11`
- Message: File include uses attacker-controlled input.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
3: 
4: <?php hint("not everything you need to play with is in a text field"); ?>
5: 
6: <form action="/LFI-12/index.php" method="GET">
7:     <input type="text" name="file">
8:     <input type="hidden" name="style" name="stylepath">
9: </form>
10: 
11: <?php include($_GET['stylepath']); ?>
```

### rules.shadowprobe-php-file-include (semgrep:rules.shadowprobe-php-file-include)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/File Inclusion/lfi6.php:13`
- Message: File include uses attacker-controlled input.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
5: <?php hint("will include the arg specified in the POST parameter \"page\"");  ?>
6: 
7: 
8: <form action="/LFI-6/index.php" method="POST">
9:     <input type="text" name="page">
10: </form>
11: 
12: <?php
13: include($_POST["page"]);
14: ?>
```

### rules.shadowprobe-js-sqli-sequelize-query-concat (semgrep:rules.shadowprobe-js-sqli-sequelize-query-concat)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/SQL Injection/sql.js:11`
- Message: SQL query built using string concatenation.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
3: var app = express()
4: const Sequelize = require('sequelize');
5: const sequelize = new Sequelize('database', 'username', 'password', {
6:   dialect: 'sqlite',
7:   storage: 'data/juiceshop.sqlite'
8: });
9: 
10: app.post('/login', function (req, res) {
11:     sequelize.query('SELECT * FROM Products WHERE name LIKE ' +  req.body.username);
12:   })
```

### hardcoded_bind_all_interfaces (bandit:B104)

- Severity: MEDIUM
- Risk level: high
- Risk score: 75
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/Path Traversal/py_ctf.py:85`
- Message: Possible binding to all interfaces.
- AI confidence: 0.5

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
77:     try:
78:         template = open('/home/golem/articles/{}'.format(page)).read()
79:     except Exception as e:
80:         template = e
81: 
82:     return render_template('article.html', template=template)
83: 
84: if __name__ == "__main__":
85:     app.run(host='0.0.0.0', debug=False)
```

### hardcoded_bind_all_interfaces (bandit:B104)

- Severity: MEDIUM
- Risk level: high
- Risk score: 75
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/Server Side Template Injection/asis_ssti_pt.py:85`
- Message: Possible binding to all interfaces.
- AI confidence: 0.5

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
77:     try:
78:         template = open('/home/golem/articles/{}'.format(page)).read()
79:     except Exception as e:
80:         template = e
81: 
82:     return render_template('article.html', template=template)
83: 
84: if __name__ == "__main__":
85:     app.run(host='0.0.0.0', debug=False)
```

### Potentially unsafe spawn of attacker-controlled command (semgrep:rules.shadowprobe-js-command-injection-spawn)

- Severity: WARNING
- Risk level: medium
- Risk score: 65
- File: `/Users/roheeeee/ShadowProbe/data/repositories/Vulnerable-Code-Snippets/Command Injection/exec.js:35`
- Message: Dynamic command execution through child_process.spawn.
- AI confidence: 0.5

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
27: router.get('/run', (req,res) => {
28:    let cmd = req.params.cmd;
29:    runMe(cmd,res)
30: });
31: 
32: function runMe(cmd,res){
33: //    return spawn(cmd);
34: 
35:     const cmdRunning = spawn(cmd, []);
36:     cmdRunning.on('close', (code) => {
37:         res.send(`child process exited with code ${code}`);
38:     });
39: }
40: 
41: module.exports = router
```
