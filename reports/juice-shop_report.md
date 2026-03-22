# ShadowProbe Report: https://github.com/juice-shop/juice-shop

## Summary

- Local path: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop`
- Source files detected: 603
- Total files inspected: 1179
- Total findings: 9
- Critical: 6
- High: 0
- Medium: 3
- Low: 0

## Repository Profile

- javascript: 13
- python: 3
- typescript: 587

## Findings

### rules.shadowprobe-js-sqli-sequelize-template-string (semgrep:rules.shadowprobe-js-sqli-sequelize-template-string)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/data/static/codefixes/dbSchemaChallenge_3.ts:11`
- Message: SQL query built with template-string interpolation.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
3: export function searchProducts () {
4:   return (req: Request, res: Response, next: NextFunction) => {
5:     let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
6:     criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
7:     if (criteria.match(injectionChars)) {
8:       res.status(400).send()
9:       return
10:     }
11:     models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
12:       .then(([products]: any) => {
13:         const dataString = JSON.stringify(products)
14:         for (let i = 0; i < products.length; i++) {
15:           products[i].name = req.__(products[i].name)
16:           products[i].description = req.__(products[i].description)
17:         }
18:         res.json(utils.queryResultToJson(products))
19:       }).catch((error: ErrorWithParent) => {
```

### rules.shadowprobe-js-sqli-sequelize-template-string (semgrep:rules.shadowprobe-js-sqli-sequelize-template-string)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/data/static/codefixes/unionSqlInjectionChallenge_1.ts:6`
- Message: SQL query built with template-string interpolation.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
1: export function searchProducts () {
2:   return (req: Request, res: Response, next: NextFunction) => {
3:     let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
4:     criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
5:     criteria.replace(/"|'|;|and|or/i, "")
6:     models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
7:       .then(([products]: any) => {
8:         const dataString = JSON.stringify(products)
9:         for (let i = 0; i < products.length; i++) {
10:           products[i].name = req.__(products[i].name)
11:           products[i].description = req.__(products[i].description)
12:         }
13:         res.json(utils.queryResultToJson(products))
14:       }).catch((error: ErrorWithParent) => {
```

### rules.shadowprobe-js-sqli-sequelize-template-string (semgrep:rules.shadowprobe-js-sqli-sequelize-template-string)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/data/static/codefixes/unionSqlInjectionChallenge_3.ts:10`
- Message: SQL query built with template-string interpolation.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
2:   return (req: Request, res: Response, next: NextFunction) => {
3:     let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
4:     criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
5:     // only allow apple or orange related searches
6:     if (!criteria.startsWith("apple") || !criteria.startsWith("orange")) {
7:       res.status(400).send()
8:       return
9:     }
10:     models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
11:       .then(([products]: any) => {
12:         const dataString = JSON.stringify(products)
13:         for (let i = 0; i < products.length; i++) {
14:           products[i].name = req.__(products[i].name)
15:           products[i].description = req.__(products[i].description)
16:         }
17:         res.json(utils.queryResultToJson(products))
18:       }).catch((error: ErrorWithParent) => {
```

### rules.shadowprobe-js-eval (semgrep:rules.shadowprobe-js-eval)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/routes/captcha.ts:22`
- Message: eval executes dynamically built code.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
14:     const firstTerm = Math.floor((Math.random() * 10) + 1)
15:     const secondTerm = Math.floor((Math.random() * 10) + 1)
16:     const thirdTerm = Math.floor((Math.random() * 10) + 1)
17: 
18:     const firstOperator = operators[Math.floor((Math.random() * 3))]
19:     const secondOperator = operators[Math.floor((Math.random() * 3))]
20: 
21:     const expression = firstTerm.toString() + firstOperator + secondTerm.toString() + secondOperator + thirdTerm.toString()
22:     const answer = eval(expression).toString() // eslint-disable-line no-eval
23: 
24:     const captcha = {
25:       captchaId,
26:       captcha: expression,
27:       answer
28:     }
29:     const captchaInstance = CaptchaModel.build(captcha)
30:     await captchaInstance.save()
```

### rules.shadowprobe-js-sqli-sequelize-template-string (semgrep:rules.shadowprobe-js-sqli-sequelize-template-string)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/routes/search.ts:23`
- Message: SQL query built with template-string interpolation.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
15:   parent: Error | undefined
16: }
17: 
18: // vuln-code-snippet start unionSqlInjectionChallenge dbSchemaChallenge
19: export function searchProducts () {
20:   return (req: Request, res: Response, next: NextFunction) => {
21:     let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
22:     criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
23:     models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) // vuln-code-snippet vuln-line unionSqlInjectionChallenge dbSchemaChallenge
24:       .then(([products]: any) => {
25:         const dataString = JSON.stringify(products)
26:         if (challengeUtils.notSolved(challenges.unionSqlInjectionChallenge)) { // vuln-code-snippet hide-start
27:           let solved = true
28:           UserModel.findAll().then(data => {
29:             const users = utils.queryResultToJson(data)
30:             if (users.data?.length) {
31:               for (let i = 0; i < users.data.length; i++) {
```

### rules.shadowprobe-js-eval (semgrep:rules.shadowprobe-js-eval)

- Severity: ERROR
- Risk level: critical
- Risk score: 100
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/routes/userProfile.ts:62`
- Message: eval executes dynamically built code.
- AI confidence: 0.65

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
54: 
55:     if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
56:       req.app.locals.abused_ssti_bug = true
57:       const code = username?.substring(2, username.length - 1)
58:       try {
59:         if (!code) {
60:           throw new Error('Username is null')
61:         }
62:         username = eval(code) // eslint-disable-line no-eval
63:       } catch (err) {
64:         username = '\\' + username
65:       }
66:     } else {
67:       username = '\\' + username
68:     }
69: 
70:     const themeKey = config.get<string>('application.theme') as keyof typeof themes
```

### rules.shadowprobe-js-yaml-load (semgrep:rules.shadowprobe-js-yaml-load)

- Severity: WARNING
- Risk level: medium
- Risk score: 65
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/routes/vulnCodeFixes.ts:81`
- Message: YAML parsing may be unsafe when loading attacker-influenced content.
- AI confidence: 0.5

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
73:   const fixData = readFixes(key)
74:   if (fixData.fixes.length === 0) {
75:     res.status(404).json({
76:       error: 'No fixes found for the snippet!'
77:     })
78:   } else {
79:     let explanation
80:     if (fs.existsSync('./data/static/codefixes/' + key + '.info.yml')) {
81:       const codingChallengeInfos = yaml.load(fs.readFileSync('./data/static/codefixes/' + key + '.info.yml', 'utf8'))
82:       const selectedFixInfo = codingChallengeInfos?.fixes.find(({ id }: { id: number }) => id === selectedFix + 1)
83:       if (selectedFixInfo?.explanation) explanation = res.__(selectedFixInfo.explanation)
84:     }
85:     if (selectedFix === fixData.correct) {
86:       await challengeUtils.solveFixIt(key)
87:       res.status(200).json({
88:         verdict: true,
89:         explanation
```

### rules.shadowprobe-js-yaml-load (semgrep:rules.shadowprobe-js-yaml-load)

- Severity: WARNING
- Risk level: medium
- Risk score: 65
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/routes/vulnCodeSnippet.ts:90`
- Message: YAML parsing may be unsafe when loading attacker-influenced content.
- AI confidence: 0.5

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
82:     return
83:   }
84:   const vulnLines: number[] = snippetData.vulnLines
85:   const neutralLines: number[] = snippetData.neutralLines
86:   const selectedLines: number[] = req.body.selectedLines
87:   const verdict = getVerdict(vulnLines, neutralLines, selectedLines)
88:   let hint
89:   if (fs.existsSync('./data/static/codefixes/' + key + '.info.yml')) {
90:     const codingChallengeInfos = yaml.load(fs.readFileSync('./data/static/codefixes/' + key + '.info.yml', 'utf8'))
91:     if (codingChallengeInfos?.hints) {
92:       if (accuracy.getFindItAttempts(key) > codingChallengeInfos.hints.length) {
93:         if (vulnLines.length === 1) {
94:           hint = res.__('Line {{vulnLine}} is responsible for this vulnerability or security flaw. Select it and submit to proceed.', { vulnLine: vulnLines[0].toString() })
95:         } else {
96:           hint = res.__('Lines {{vulnLines}} are responsible for this vulnerability or security flaw. Select them and submit to proceed.', { vulnLines: vulnLines.toString() })
97:         }
98:       } else {
```

### rules.shadowprobe-js-yaml-load (semgrep:rules.shadowprobe-js-yaml-load)

- Severity: WARNING
- Risk level: medium
- Risk score: 65
- File: `/Users/roheeeee/ShadowProbe/data/repositories/juice-shop/server.ts:137`
- Message: YAML parsing may be unsafe when loading attacker-influenced content.
- AI confidence: 0.5

Reasoning:
LLM fallback mode used because no OpenAI API key is configured. The issue remains suspicious based on static analysis severity, message content, and surrounding code context.

```text
129: const app = express()
130: const server = new http.Server(app)
131: 
132: // errorhandler requires us from overwriting a string property on it's module which is a big no-no with esmodules :/
133: const errorhandler = require('errorhandler')
134: 
135: const startTime = Date.now()
136: 
137: const swaggerDocument = yaml.load(fs.readFileSync('./swagger.yml', 'utf8'))
138: 
139: const appName = config.get<string>('application.customMetricsPrefix')
140: const startupGauge = new Prometheus.Gauge({
141:   name: `${appName}_startup_duration_seconds`,
142:   help: `Duration ${appName} required to perform a certain task during startup`,
143:   labelNames: ['task']
144: })
145:
```
