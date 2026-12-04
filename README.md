# PhishGuard API (AWS Lambda + API Gateway)

Serverless URL risk scoring for the PhishGuard graduation project. `POST /scan` returns a 0-100 score, a label (`low_risk`, `suspicious`, `phishing_likely`) and plain-language reasons for each URL.

**What it is:** a transparent heuristic baseline (IP host, HTTP, '@' trick, punycode, brand impersonation, abused TLDs, keywords, random-looking names). Standard library only.
**What it is not:** a trained model. Do not quote accuracy until you evaluate it on a labelled dataset (for example the project's own URL test set) and report precision/recall/F1.

```bash
pip install pytest && pytest -q
cd terraform && terraform init && terraform apply -var api_token=CHOOSE_A_SECRET
curl -s -X POST "$(terraform output -raw scan_url)" -H 'x-api-token: CHOOSE_A_SECRET' -H 'content-type: application/json' \
  -d '{"urls":["https://paypal.account-verify.top/signin","https://github.com"]}'
```
Protections: shared-secret header, max 20 URLs per call, 2048 chars each, API throttling 5 rps, Lambda concurrency 5.
Cost: Lambda and HTTP API free tier covers normal use; roughly 0 to 1 USD per month.
`extension/` is a minimal Chrome MV3 client that shows a badge. Replace the API URL and token locally; do not publish a real token.

## Verified deployment evidence
Deployed to a real AWS account (us-east-1) on 2026-12-04, called, then destroyed. Real output in [`evidence/`](evidence/):
- `01-terraform-init.log`, `02a-terraform-apply-FAILED-first-attempt.log`, `02-terraform-apply.log`, `03-api-request-response.txt`, `04-terraform-destroy.log`
- First apply **failed**: new AWS accounts have a Lambda account concurrency limit of 10 and reject `reserved_concurrent_executions = 5`. Fixed by adding `var.reserved_concurrency` (default `-1`, no reservation; API Gateway throttling at 5 rps still applies). Second apply succeeded (4 added, 1 replaced).
- `POST /scan` returned 200 with scores 64 (`phishing_likely`), 0 (`low_risk`), 45 (`suspicious`); wrong token gave 401; 21 URLs gave 400. The API token is redacted in the log.
- `terraform destroy` removed all 8 resources; the Lambda log group was deleted by hand.
