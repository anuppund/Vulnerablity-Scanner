# Sample Scan Targets

Use only **authorized** lab environments for testing:

| Application | Typical URL | Purpose |
|-------------|-------------|---------|
| OWASP Juice Shop | `http://localhost:3000` | Modern vulnerable web app |
| DVWA | `http://localhost/dvwa` | Classic PHP vulnerabilities |
| WebGoat | `http://localhost:8080/WebGoat` | OWASP training platform |

```bash
webvulnscan scan -f samples/targets.txt --format html json pdf
```
