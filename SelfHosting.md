# Self-hosting LiteLogin

This guide deploys LiteLogin into your own AWS account and gets it to the point where an app can sign users in. It assumes you're comfortable with AWS, DNS and Terraform (or OpenTofu).

A deployment is one **environment** in one AWS account: its tables, signing keys, Lambda functions, CloudFront distribution, WAF, email and monitoring. Every resource is named `litelogin-<environment>-…`. Run more environments (say `staging` and `prod`) in separate accounts.

## Before you start

**An AWS account** used only for LiteLogin, with administrator access while you set it up. Everything runs in **us-east-1**: CloudFront certificates and WAF web ACLs must be there, and the deployment refuses any other Region.

**A domain for login hosts.** Each org gets a default login host at `<label>.<domain>`, for example `acme.login.example.com` under `login.example.com`. The deployment creates a Route 53 zone for this domain. You must be able to delegate it there by adding NS records at its parent, or at your registrar if it's a top-level domain. Orgs can also have custom hosts on their own domains (see [Custom domains](#custom-domains)).

**Tools:**

| Tool | Version |
| -- | -- |
| OpenTofu or Terraform | 1.10 or later |
| Go | 1.21 or later. The build downloads the exact toolchain it needs. |
| AWS CLI | v2 |
| `make`, `zip`, `jq`, `git`, `curl`, `dig` | any |

**Quotas to check first.** These take time, so request them before you deploy:

| Quota | Why | Where |
| -- | -- | -- |
| Lambda concurrent executions | New accounts can start at 10. That's enough to try LiteLogin, but real traffic is throttled. Request 1000. | Service Quotas → AWS Lambda → Concurrent executions |
| SES production access | New accounts are in the SES sandbox and can only email verified addresses, so registration, verification and password reset emails won't reach users. | SES console → Account dashboard → Request production access |

The KMS signing quota (1000 RSA operations per second) covers about 50 sign-ins and 200 token refreshes per second with room to spare; see test/load/README.md.

## Quick deploy

`scripts/deploy.sh` does steps 2 to 5 below for you, from an empty account to a healthy deployment:

```sh
export AWS_PROFILE=<the account's profile>
scripts/deploy.sh prod --domain login.example.com     # --setup full for custom hosts and the full WAF
```

It creates `infra/envs/prod` from the example with `setup = "lean"` ([Cost.md](Cost.md#setups)), creates the state bucket, builds, and deploys the DNS zone first. It then shows the NS records to add at your DNS provider and waits until public DNS has them. After that it deploys everything else, creates the first signing key, saves the CLI's endpoint and runs `litelogin status`. It shows you each plan and asks before applying it, and it asks before using the account.

If it stops, for an error, a declined plan or DNS that isn't delegated yet, fix what it says and run `scripts/deploy.sh prod` again: it works out from the deployment's state what's left to do. The same command upgrades an existing deployment after `git checkout <new version>`.

Without a terminal (in CI, or run by another tool), it never waits or asks. It stops with exit status 3 at each of those points, saying how to continue: `--account <id>` confirms the account, `--apply-plan <file>` applies the plan it saved once you've reviewed it, and running it again checks DNS again. `scripts/deploy.sh --help` lists its options.

### With Claude Code

The repository includes a [Claude Code](https://claude.com/claude-code) skill, `.claude/skills/litelogin`, that deploys and operates LiteLogin with these same tools. Open Claude Code in the repository and ask in your own words, for example:

- "Deploy LiteLogin to prod with the litelogin-prod profile, using login.example.com"
- "Upgrade prod to the latest version"
- "Check whether dev is healthy" or "Why is sign-in failing on prod?"
- "Create an org called Acme with a client for https://app.acme.com/callback"
- "Add login.acme.com as a custom host for Acme"
- "Remove the staging deployment"

It runs `scripts/deploy.sh` and handles each of its stops by asking you: it shows the AWS account and waits for you to confirm it, gives you the NS records and checks every name server of the parent domain once you've added them, and summarizes each plan, naming anything it replaces or destroys, before applying exactly that plan. It also follows a few rules whatever you ask: it names the AWS profile on every AWS command and never falls back to the default one, never applies a plan you haven't seen, and asks before each destructive command (deleting or disabling, revoking sessions, rotating a secret, removing a deployment). For problems it starts from `litelogin status` and the function logs, and for removal it follows [Removing a deployment](#removing-a-deployment) step by step. The skill is a Markdown file: read it to see exactly what it does.

The sections below are the same steps by hand.

## 1. Get the code

```sh
git clone <repository URL> litelogin
cd litelogin
git checkout <version>     # the commit or tag you want to run
```

## 2. Create the state bucket

Terraform state goes in an S3 bucket in the same account. With administrator credentials for the account:

```sh
export AWS_PROFILE=<your profile>
scripts/bootstrap-account.sh <environment> --region us-east-1 --state-only
```

`<environment>` is the name you choose: 2 to 16 lower case letters and digits, starting with a letter, for example `prod`. The script creates `litelogin-tofu-state-<account-id>` (versioned, encrypted, private, TLS only). Running it again is safe.

Leave out `--state-only` if you'll deploy from GitHub Actions: the script then also creates the OIDC provider and the deploy and plan roles that `.github/workflows` uses (`scripts/bootstrap-account.sh --help`).

## 3. Configure the environment

```sh
cp -r infra/envs/example infra/envs/<environment>
cd infra/envs/<environment>
```

The bootstrap script writes `backend.hcl` only if this directory already exists. If you created it afterwards, copy `backend.hcl.example` to `backend.hcl` and fill in the bucket, key and region the script printed.

Copy `terraform.tfvars.example` to `terraform.tfvars` and set:

| Variable | |
| -- | -- |
| `environment` | The name from step 2. |
| `default_host_domain` | The domain for default login hosts, e.g. `login.example.com`. |
| `alarm_email` | Where alarms go. Optional; the address must confirm the SNS subscription. |
| `setup` | `"full"` (the default) or `"lean"`, for small deployments: about $16 a month less, but no custom login hosts, fewer WAF rules and metrics, and DynamoDB's own key for the tables. [Cost.md](Cost.md#setups) compares them. |

`setup` sets the defaults for CloudFront, the WAF, tracing, metrics, the dashboard, Lambda's logs and table encryption. To change one of them alone, set its override: `cloudfront_plan` (`"free"` or `"pay-as-you-go"`), `custom_hosts`, `tracing` (`"xray"` or `"off"`), `metrics` (`"all"` or `"alarmed"`), `dashboard`, `lambda_logs` (`"all"` or `"failures"`) or `table_encryption` (`"customer-managed"` or `"aws-owned"`; [Architecture.md](Architecture.md#data) has the trade-off). Each is described in `infra/modules/environment`, and a plan fails with a combination that can't work, such as the Free plan with custom hosts.

Both files are git-ignored.

## 4. Build

From the repository root:

```sh
make package     # the Lambda packages, in dist/
make cli         # the litelogin CLI, as dist/litelogin
```

Builds are reproducible: the same commit always produces the same packages.

## 5. Deploy

In `infra/envs/<environment>`, using `tofu` or `terraform`:

```sh
tofu init -backend-config=backend.hcl
```

**First, the DNS zone.** The TLS certificate and email identity are validated through DNS, so the zone must be delegated before the rest can finish:

```sh
tofu apply -target=module.litelogin.module.dns
tofu output dns_name_servers
```

Add those four name servers as NS records for `default_host_domain` at its parent. Then wait until the delegation resolves:

```sh
dig +short NS login.example.com     # should list the four name servers
```

**Then everything else.** Review the plan before you apply it:

```sh
tofu plan -out=tfplan
tofu apply tfplan
```

The first apply takes about 15–30 minutes, mostly for the certificate to validate and the CloudFront distributions to deploy.

**Create the first signing key.** The rotation function runs daily. Run it once now so tokens can be signed:

```sh
aws lambda invoke --function-name "$(tofu output -raw rotate_function_name)" \
  --cli-binary-format raw-in-base64-out --payload '{}' rotate.json
cat rotate.json     # "active" names the signing key
```

**Check it.** Through CloudFront, `/healthz` answers. A request made straight to the function URL is refused:

```sh
curl -fsS "https://$(tofu output -raw edge_domain_name)/healthz"
curl -s -o /dev/null -w '%{http_code}\n' "$(tofu output -raw auth_function_url)healthz"   # 403
```

## 6. Operators and the CLI

The CLI manages the deployment through the Admin API, signing each request with the caller's AWS credentials. **Anyone allowed to call the Admin API manages every org**, so grant access only to the people who run the deployment. This identity policy is all they need:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CallTheAdminAPI",
      "Effect": "Allow",
      "Action": "lambda:InvokeFunctionUrl",
      "Resource": "arn:aws:lambda:us-east-1:<account-id>:function:litelogin-<environment>-admin",
      "Condition": { "StringEquals": { "lambda:FunctionUrlAuthType": "AWS_IAM" } }
    },
    {
      "Sid": "OnlyThroughTheFunctionURL",
      "Effect": "Allow",
      "Action": "lambda:InvokeFunction",
      "Resource": "arn:aws:lambda:us-east-1:<account-id>:function:litelogin-<environment>-admin",
      "Condition": { "Bool": { "lambda:InvokedViaFunctionUrl": "true" } }
    },
    {
      "Sid": "FindTheAdminAPI",
      "Effect": "Allow",
      "Action": "lambda:GetFunctionUrlConfig",
      "Resource": "arn:aws:lambda:us-east-1:<account-id>:function:litelogin-<environment>-admin"
    }
  ]
}
```

Lambda requires both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` for function URLs created since October 2025. The conditions limit them to calls through the URL. `lambda:GetFunctionUrlConfig` is needed only for `--environment`, which looks the endpoint up; with `--endpoint` it isn't.

Save the endpoint once, then create an org and a client:

```sh
dist/litelogin configure --profile <your profile> --environment <environment>
export AWS_PROFILE=<your profile>

dist/litelogin init --org "Acme" --client "Acme Portal" --redirect-uri https://app.acme.com/callback
```

`init` creates the org, its user pool, its default login host (`acme.login.example.com`) and a client. It prints the issuer URL, the client ID and the client secret. **The secret is shown only once;** `litelogin client rotate-secret` issues a new one. Configure your app with the issuer, and it finds everything else through `https://<issuer>/.well-known/openid-configuration`.

To try a client end to end as its app would, add a loopback redirect URI and run `client test`. It opens a browser to sign in, then checks the code exchange, the ID token, `/userinfo` and a refresh:

```sh
dist/litelogin client update CLIENT --redirect-uri https://app.acme.com/callback --redirect-uri http://127.0.0.1/callback
dist/litelogin client test CLIENT
```

`dist/litelogin status --environment <environment>` checks a deployment: the functions, the signing key and its rotation, CloudFront, the DNS delegation (asking the parent domain's own name servers whether they delegate to the zone's), a login host over HTTPS, and any alarm that's firing. Each problem comes with what to do about it. It exits with status 1 if a check fails, and `-o json` gives the results to scripts.

`dist/litelogin help` lists every command. With Claude Code, you can ask for these tasks in your own words ([With Claude Code](#with-claude-code)).

## Admin console

The admin console is a web interface for the same work as the CLI, at `https://console.<default_host_domain>`. It's optional. Its admins sign in through LiteLogin itself, on the login host of an org kept for them, the console org. **Every user of the console org manages every org**, as an Admin API caller does, so keep its users to the people who run the deployment.

1. Create the console org, with registration off. Its login host is `admin.<default_host_domain>` here; any label but `console` works:

   ```sh
   dist/litelogin org create --name Console --host-label admin --registration=false --passkeys
   dist/litelogin pool update POOL --name "Console admins" --mfa-required
   ```

   `POOL` is the org's `default_pool_id`. `--mfa-required` makes every admin set up an authenticator app at their first sign-in.

2. Create the console's client. Its secret isn't needed: step 4 replaces it, so don't keep the output.

   ```sh
   dist/litelogin client create --org ORG --host admin.login.example.com --name Console \
     --grant-types authorization_code \
     --redirect-uri https://console.login.example.com/callback \
     --post-logout-redirect-uri https://console.login.example.com/signed-out -o json > /dev/null
   dist/litelogin client list --org ORG    # the client's ID
   ```

3. Turn the console on in `terraform.tfvars`, then plan and apply as in [5. Deploy](#5-deploy):

   ```hcl
   console = {
     client_id = "<the client's ID>"
     issuer    = "https://admin.login.example.com"
   }
   ```

   This adds the console's Lambda and a CloudFront distribution for `console.<default_host_domain>`. With `cloudfront_plan = "free"` the distribution gets a Free plan and a web ACL of its own (an account can have three Free plans); otherwise it shares the login hosts' web ACL.

4. Give the client a secret, stored where the console reads it. The `console_rotate_secret_command` output is this command with your values:

   ```sh
   dist/litelogin console rotate-secret --client CLIENT --parameter /litelogin-<environment>/console/client-secret
   ```

   It stores the new secret in that SSM parameter (a SecureString) and never shows it. It needs `ssm:PutParameter` on the parameter, besides the Admin API. Run it again to rotate the secret; the console uses the new one from its next sign-in.

5. Invite the admins. Each gets an email to set a password:

   ```sh
   dist/litelogin user create --pool POOL --email you@example.com --invite
   ```

To turn the console off, set `console = null` and apply. Terraform doesn't remove the parameter, which it never managed: `aws ssm delete-parameter --name /litelogin-<environment>/console/client-secret`.

## Custom domains

An org can serve sign-in on its own domain, such as `login.acme.com`:

```sh
dist/litelogin host add --org ORG login.acme.com     # shows cname_target
```

The domain's owner creates a CNAME from `login.acme.com` to `cname_target`. LiteLogin waits for the CNAME, requests a certificate, and verifies the host once the certificate is issued. That usually takes 10–20 minutes. Check progress with `host status`, where `work_last_error` says what it's waiting for. Then move clients onto the host:

```sh
dist/litelogin host status login.acme.com
dist/litelogin host add-client login.acme.com CLIENT
```

A client on a new host has a new issuer (`https://login.acme.com`), so its app must be reconfigured. Apps that identify users by `iss` + `sub` will see existing users as new.

To remove a host, move its clients off it, then run `dist/litelogin host remove login.acme.com`. **Tell the domain's owner to delete the CNAME** once it's removed: a record left pointing at LiteLogin can't be claimed by anyone else without an operator, but it shouldn't linger.

Custom hosts are optional, and Lean has none. Set `custom_hosts = false` to deploy without them: Terraform doesn't create the multi-tenant distribution and connection group they're served through, `host add` answers that custom hosts aren't configured, and default hosts work as before. Before turning it off in a deployment that has custom hosts, remove every one and wait until `host list` no longer shows them, as in [Removing a deployment](#removing-a-deployment). Turning it off saves nothing by itself, but it leaves the default hosts' distribution as the only user of its web ACL and host function, which a CloudFront flat-rate plan requires ([Cost.md](Cost.md#cloudfront-flat-rate-plans)).

Without custom hosts, `cloudfront_plan = "free"` (Lean's default) puts the default hosts' distribution, its WAF and the Route 53 zone on CloudFront's Free flat-rate plan, about $10.50 a month less. The plan's WAF allows no rule that matches paths or labels, so it drops the stricter rate limit on the sign-in endpoints (only the 3,000 requests per 5 minutes per IP limit for every path remains) and the `loopback-redirects` rule (its four Common rule set rules then only count). The plan also allows only AWS managed cache policies, so discovery and JWKS aren't cached at the edge. Account lockout still limits password guessing per account. Use it for small deployments; it's meant for up to 1 million requests a month, about 65,000 sign-ins. Turning it off takes a few minutes longer than other changes: Terraform waits 3 minutes after cancelling the plan before putting the rules back.

## Passkeys

Passkeys are off by default. Turn them on per user pool:

```sh
dist/litelogin pool update POOL --passkeys
```

Users can then add a passkey on their account page and sign in with it, on every login host of the pool. A passkey works only on the host it was made on: moving an org's clients to a new host means its users add new passkeys there. To remove a lost passkey for a user, use `dist/litelogin user passkey list USER` and `user passkey remove USER PASSKEY`, which also signs the user out everywhere.

### Two-factor sign-in

Users can turn on two-factor sign-in with an authenticator app on their account page. To require it for everyone in a pool:

```sh
dist/litelogin pool update POOL --mfa-required
```

Within 30 seconds (the Auth Lambda caches configuration that long), users without it set it up at their next sign-in (after verifying their email); passkey sign-ins already count. Sessions and refresh tokens from password-only sign-ins stop working at their next use.

A user who lost both their authenticator app and their recovery codes needs an administrator: check it's really them, then run `dist/litelogin user reset-2fa USER`. That turns it off, signs them out everywhere and emails them (pass `--host` if the org's default host isn't on their pool).

### Social sign-in

Social sign-in is being built ([#37](https://github.com/litelogin/litelogin/issues/37)). OpenID Connect providers (Google, Microsoft and others) work: the sign-in and registration pages show a "Continue with" link for each provider a host lists, and a first sign-in creates the account when the pool allows registration. Users with an account link providers from their account page: a provider account whose email is already registered isn't linked automatically. GitHub and Apple providers can be configured but aren't shown yet. `litelogin user identity list USER` shows a user's linked accounts, and `user identity unlink USER IDP` removes one and logs them out everywhere.

Each org registers its own app with each provider, with the callback URL of every login host of the pool as a redirect URI: `https://HOST/federation/callback`.

| Provider | Where to register | `--type` | What it needs |
| -- | -- | -- | -- |
| Google | Google Cloud console, OAuth client ID (web application) | `oidc`, `--issuer https://accounts.google.com` | client ID and secret |
| Microsoft | Microsoft Entra admin center, App registrations | `oidc`, `--issuer https://login.microsoftonline.com/TENANT/v2.0` | client ID and secret |
| GitHub | GitHub settings, Developer settings, OAuth Apps | `github` | client ID and secret |
| Apple | Apple Developer, Identifiers (a Services ID) and Keys (Sign in with Apple) | `apple` | the Services ID, team ID, key ID and the key's `.p8` file |

Then add the provider to the pool, and show it on a host:

```sh
dist/litelogin idp create --pool POOL --id google --type oidc --name Google \
  --issuer https://accounts.google.com --client-id CLIENT_ID --client-secret-file secret.txt --trust-email-verified
dist/litelogin host update login.acme.com --idps google
```

Two settings decide how much LiteLogin trusts a provider. Both are off by default:

- `--trust-email-verified`: a new user's email counts as verified when the provider says so. Turn it on only for providers that verify every address they vouch for, such as Google and Apple. Otherwise LiteLogin sends its own verification email, and a password reset by the email's owner removes the provider account that created the user. For Microsoft, the email counts as verified only with the `xms_edov` optional claim, which you add to the app registration's token configuration.
- `--mfa-amr` and `--mfa-acr`: the `amr` or `acr` values in the provider's ID token that count as two factors, such as `--mfa-amr mfa`. Without them, a sign-in through the provider is one factor, and the pool's two-factor rules apply.

Secrets are read from a file, or from stdin with `-`, so they stay out of shell history. They're encrypted with a KMS key that only the Auth Lambda can decrypt with, and are never shown again: `idp update POOL IDP --client-secret-file ...` replaces one. `idp get POOL IDP` lists the callback URLs to register.

A sign-in through a provider counts as two factors only if the provider says so: `mfa` in its ID token's `amr`, or a value you list with `--mfa-amr` or `--mfa-acr`. Otherwise the pool's rules apply as for a password: users with an authenticator app give a code, and in a pool with `mfa_required` users set one up. Tokens say how the user signed in (`amr` `fed`, `acr` `urn:litelogin:acr:fed`), so apps that need a strong sign-in can check.

## Monitoring

- **Dashboard:** `tofu output dashboard` links to the environment's CloudWatch dashboard (Full only, or `dashboard = true`). It shows sign-ins, token issuance, latency (from the log, with Logs Insights), security events (such as reused refresh tokens), failures and background work.
- **Alarms:** every alarm notifies the SNS topic `litelogin-<environment>-alarms`. Set `alarm_email`, or subscribe the topic to your paging tool.
- **Tracing:** Full traces the Auth Lambda with AWS X-Ray, at $5 per million requests. Set `tracing = "off"` to turn it off.
- **Reduced monitoring:** Lean's `metrics = "alarmed"`, `dashboard = false` and `lambda_logs = "failures"` cost $4.80 a month less, for small deployments ([Cost.md](Cost.md#reduced-monitoring)). The alarms still cover the same failures, but there's no dashboard: only the metrics alarms use are published, and the rest (sign-ins, tokens issued, failures by reason) are log fields, which CloudWatch Logs Insights can count. Successful invocations log no `platform.start` or `platform.report` line.

## Upgrading

```sh
git fetch && git checkout <new version>
make package
cd infra/envs/<environment>
tofu init -backend-config=backend.hcl
tofu plan -out=tfplan      # review it: look for anything replaced or destroyed
tofu apply tfplan
```

Lambda code updates take effect without downtime. Each package is signed with the environment's AWS Signer profile, and the functions accept only code that profile signed, so deploy through Terraform, not `aws lambda update-function-code`. To roll back, check out the previous version and do the same.

Upgrading from a version with the synthetic monitor removes its Lambda function, schedule and alarm. Its configuration parameter (`/litelogin-<environment>/canary`) was never managed by Terraform: delete it with `aws ssm delete-parameter`.

Upgrading from a version before `setup` replaces two variables: `cloudfront_free_plan = true` is now `cloudfront_plan = "free"`, and `monitoring = "reduced"` is `metrics = "alarmed"`, `dashboard = false` and `lambda_logs = "failures"` (or `setup = "lean"` for all of them, with no custom hosts). `tracing` takes `"xray"` or `"off"` instead of a bool, and is on by default in Full: set `tracing = "off"` to keep it off.

Upgrading a Lean deployment from a version before `table_encryption` switches its tables from the customer managed key to DynamoDB's AWS owned key, in place and without downtime, and schedules the old key's deletion (the plan shows it destroyed). A key pending deletion can't be used, so point-in-time restore points from before the switch can no longer be restored. To keep them, or the customer managed key, set `table_encryption = "customer-managed"`.

Upgrading from a version where registration and passkeys were login host settings moves them to the user pool. Before deploying, copy them to the pools, with the environment's AWS credentials:

```sh
LITELOGIN_CONFIG_TABLE=litelogin-<environment>-config LITELOGIN_SESSION_TABLE=litelogin-<environment>-session \
  go run ./cmd/migratepools          # shows what each pool gets; add -apply to write it
```

A pool gets registration if any of its hosts had it on, and passkeys likewise. Until a pool has the settings, both are off in it, so run it before the deploy. It leaves pools that already have them alone, so running it again is safe.

## Deploying from GitHub Actions

The repository's workflows deploy from a fork as well as from here. Bootstrap each account without `--state-only`:

```sh
scripts/bootstrap-account.sh <environment> --region us-east-1 --repo <owner>/<repo> --github
```

That creates:

- a GitHub OIDC identity provider in the account
- a `litelogin-deploy` role, which only jobs in the matching GitHub environment can assume
- a read-only `litelogin-plan` role, for pull requests. Code from a pull request's branch runs with it, so it can't read table items, logs, queue messages or WAF samples, or use KMS keys
- with `--github`, the GitHub environment (main branch only, approval required for `prod`) and the variables the workflows read

No AWS credentials are stored in GitHub.

| Workflow | Trigger | What it does |
| -- | -- | -- |
| `ci.yml` | Pushes to `main`, pull requests | Vet, tests (with DynamoDB Local), lint, `govulncheck`, Terraform format and validate |
| `plan.yml` | Pull requests that touch code or infrastructure | `terraform plan` per environment, with the plan role; the plan is in the job summary |
| `deploy.yml` | CI passing on `main`, or by hand | Builds the packages once, then for each environment: applies, runs key rotation, and smoke-tests `/healthz` and a signed Admin API call |

The workflows act only on environments that are set up. Plan covers every environment with both the repository variable `TF_STATE_BUCKET_<ENVIRONMENT>`, which `--github` sets, and a root module in `infra/envs/<environment>`. Deploy runs `dev` once its variable exists. `qa` and `prod` are commented-out jobs in `deploy.yml`; uncomment them once their accounts are bootstrapped. Until then, a fork runs CI only. The workflows accept the environment names `dev`, `qa` and `prod`.

## Data and backups

- **Config table** (orgs, pools, users, clients, hosts): point-in-time recovery is on.
- **Session table** (sessions, codes, refresh tokens): items expire on their own. Point-in-time recovery is off, because restoring stale sessions has little value.
- Both tables have **deletion protection**.
- **Signing keys** are KMS keys that the rotation function creates and retires. A retired key is scheduled for deletion, not deleted at once.

## Removing a deployment

The [Claude Code skill](#with-claude-code) can take you through these steps, asking before each one.

1. Remove every custom host (`litelogin host remove`) and wait until `litelogin host list` no longer shows them. Their CloudFront tenants are created by LiteLogin, not by Terraform, and the distribution they belong to can't be deleted while they exist.
2. Set `deletion_protection = false` on the `litelogin` module in `main.tf`, then plan and apply.
3. Run `tofu destroy`.
4. Delete the console's client secret parameter, if the console was on, which Terraform didn't create: `aws ssm delete-parameter --name /litelogin-<environment>/console/client-secret`.
5. Schedule deletion of the signing keys, which Terraform didn't create. They're tagged `litelogin-purpose=token-signing` and `litelogin-environment=<environment>`.
6. Delete the NS records for `default_host_domain` at its parent domain's DNS provider. Records left pointing at the deleted Route 53 zone let anyone who creates a zone of that name serve your login hosts' domain. Check each of the parent's name servers: `dig +norec +noall +authority NS <domain> @<parent name server>` should print nothing.

KMS keys are deleted after AWS's waiting period. The state bucket is left for you to delete.

## Security

ThreatModel.md lists the threats LiteLogin is designed against, the control for each, and where it's implemented. Architecture.md, "Security", summarizes the controls.
