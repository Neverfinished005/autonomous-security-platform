# Task 036: hosting options for the webhook service (decision brief, no build)

Status: BRIEF ONLY, founder to decide. Nothing gets provisioned from this brief.
Window: before the first design partner. Related: D-002 (hosted on AWS), 019, 032.

## What has to be hosted
- **`autosp serve`** is the GitHub webhook endpoint. It's stdlib `http.server`, with no TLS of its
  own. It verifies signatures, records deliveries, moves jobs on approval and merge, and writes
  reports.
- It needs:
  - **PostgreSQL** with RLS, migrations 0001-0005 and the audit log;
  - **two secrets**: the App private key and the webhook secret;
  - **a disk** for reports and RED's stored test artifacts.
- **It will need Docker once Task 032 ships.** The retention loop re-runs RED's test in the sandbox
  on the merged tree, triggered by the merge webhook.
- **Pipeline runs** (`autosp run`) need Docker for the sandbox, and today they run on a laptop.
  Whatever hosts the webhook either runs the sandbox too, or hands that work to a machine that can.
- **Volume is tiny:** a pilot means a handful of webhooks a day. GitHub expects a reply within 10
  seconds.
- **smee is a development relay** and isn't suitable for a partner's production webhooks.

## Options
All prices are **rough monthly list prices, checked 2026-10-15 from third-party pages**. They're
UNVERIFIED and must be re-checked on the provider's own page before buying. They don't include
tax, data transfer beyond the included allowance, or the model API.

| | A. One small VM | B. Container service + managed DB | C. Serverless + managed DB |
|---|---|---|---|
| Example | AWS Lightsail 2 GB (about $12) or EC2 t3.small; Hetzner CX23 (about €5.50) if leaving AWS is acceptable | AWS ECS Fargate or App Runner, plus RDS PostgreSQL db.t4g.micro (about $12 plus storage) | Google Cloud Run (free tier covers this volume) or AWS Lambda behind API Gateway, plus Neon/Supabase or RDS |
| Rough monthly cost | **$12-30**: VM, plus Postgres on the box or about $15 more for RDS, plus backups to S3 (cents) | **$45-70**: Fargate task 24/7, a load balancer (often the biggest line), RDS, Secrets Manager. **Plus a worker VM** for the sandbox | **$0-25**: requests stay in the free tier; the DB is the cost. **Plus a worker VM** for the sandbox |
| Setup effort | **1-2 days**: Docker, Caddy (automatic Let's Encrypt TLS), systemd unit, Postgres, backups, firewall | **3-5 days**: image build, task definition, load balancer, VPC and security groups, RDS, IAM, secrets wiring, plus the worker | **2-4 days**: Cloud Run accepts our container as is; Lambda needs a request adapter (code change). Plus the worker |
| Runs the sandbox? | **Yes**, same host | **No**: Fargate has no Docker daemon | **No** |
| TLS | Caddy in front, auto-renewing certificate | Load balancer with an ACM certificate | Provided by the platform |
| Secrets | Root-only env file loaded by systemd (or AWS SSM Parameter Store, free tier) | Secrets Manager or SSM, injected into the task | Secret Manager / SSM |
| Database | Postgres container on an encrypted disk, nightly `pg_dump` to S3; or RDS | RDS: encrypted, automatic backups, patched by AWS | Managed Postgres (encryption and backups by the provider) |
| Main weakness | One host holds the DB, the secrets **and** the sandbox. The sandbox controls (no socket, no host credentials, egress blocked; tests in 004/008) are what keep them apart. Single point of failure; we patch the OS | Most moving parts and the highest fixed cost for a pilot; still needs a second machine for the sandbox | Two clouds or two systems to run; a cold start adds 1-3 s (fine against GitHub's 10 s); Cloud Run is not AWS (D-002) |
| Path to the AWS plan | Direct. On AWS it moves piece by piece: DB to RDS, webhook to ECS, VM becomes the sandbox worker pool (later microVMs) | Already the target shape for the control plane | Lambda is AWS but a different shape; Cloud Run would be thrown away |

## Security basics, whichever option
- **TLS only**, with nothing listening on plain HTTP except the redirect. The service binds to
  127.0.0.1 behind the TLS proxy (it already defaults to 127.0.0.1).
- **Secrets** never go in the image, the repo or the database (as today). The App private key file
  is readable by the service user only. Rotation steps go in the runbook (Task 035).
- **Database:**
  - encrypted at rest (encrypted EBS volume or RDS encryption);
  - not reachable from the internet;
  - the app connects as the non-bypassing RLS role, never the owner;
  - backups tested by restoring one.
- **Firewall:** only 443 inbound (plus SSH from one admin IP, or SSM Session Manager with no SSH at
  all). The sandbox network stays internal, and cloud-metadata egress stays blocked (already
  tested, and must be re-run on the host: `scripts/verify.sh` includes the Docker probes).
- **Logs:** the service already logs delivery id, event and outcome only. Ship them to CloudWatch
  or keep them on disk with rotation.

## Prices re-checked on AWS's own sources (2026-10-29)
Sources:
- the Lightsail pricing page (aws.amazon.com/lightsail/pricing);
- AWS's public RDS price list for us-east-1, published 2026-10-29T07:06:35Z
  (pricing.us-east-1.amazonaws.com).

Monthly figures assume 730 hours. US East (N. Virginia), on-demand, before tax.

| Item | Price (AWS) | Monthly |
|---|---|---|
| Lightsail Linux 2 GB / 2 vCPU / 60 GB SSD / 3 TB transfer (public IPv4) | $12/month | **$12** |
| Lightsail Linux 4 GB / 2 vCPU / 80 GB SSD / 4 TB | $24/month | $24 |
| RDS PostgreSQL db.t4g.micro, Single-AZ | $0.016/hour | **$11.68** |
| RDS PostgreSQL db.t4g.small, Single-AZ | $0.032/hour | $23.36 |
| RDS gp3 storage | $0.115 per GB-month | 20 GB = **$2.30** |
| RDS backup storage beyond the free allocation (equal to the DB size) | $0.095 per GB-month | ~$0 at pilot size |
| T4g CPU credits, only if sustained use exceeds baseline | $0.075 per vCPU-hour | usually $0 |

- **Recommended plan:** Lightsail 2 GB + RDS db.t4g.micro + 20 GB gp3 = **about $26/month**. That
  falls inside the brief's $25-30 estimate.
- **If the sandbox's Semgrep container (1 GB memory limit) proves tight on 2 GB:** the 4 GB plan
  makes it **about $38/month**.
- **Lightsail managed databases instead of RDS:** the $15/month plan has **no encryption** (the
  page lists "Encryption: No"), which fails D-002's encryption-at-rest requirement. The cheapest
  encrypted plan is $30/month (2 GB). RDS db.t4g.micro is cheaper and encrypted.
- **Not priced:**
  - the Lightsail-to-RDS connection (VPC peering, free to set up; small data-transfer charges are
    possible);
  - S3 for off-box dumps (cents);
  - tax.

  The Lightsail database plans weren't confirmed as PostgreSQL on that page.

## Recommendation
**Option A on AWS: one Lightsail or EC2 instance in the region the later AWS deployment will use,
with RDS for Postgres from day one** (about $25-30 a month in total).
- It's the only option that runs the sandbox without a second machine, and 032 makes that a hard
  requirement for the webhook host.
- Putting Postgres on RDS takes the riskiest piece (customer finding data, the audit log) off the
  box that runs untrusted code, and gives encrypted, automatic backups. D-002 asks for encryption at
  rest from day one.
- Everything else moves into the AWS plan without rework.
- If cost matters more than separation for the first pilot, Postgres on the same VM with nightly
  encrypted dumps to S3 saves about $15 a month. I'd only do that before any real customer data
  arrives.

## Decision needed
1. A, B or C (I recommend A).
2. Postgres on RDS, or on the VM for now (I recommend RDS).
3. Region (it should match where design partners expect their data, likely us-east-1 or
   eu-central-1).

## Not in this brief
Building anything, multi-tenant isolation beyond today's RLS, high availability, microVM sandboxes,
and SOC 2 controls. Those are in the post-launch AWS hardening in docs/ROADMAP.md.

Sources (checked 2026-10-15, third-party, UNVERIFIED):
- [Lightsail pricing guide](https://onedollarvps.com/pricing/aws-lightsail-pricing.html)
- [db.t4g.micro pricing](https://www.bytebase.com/dbcost/rds/instance/db.t4g.micro/)
- [Cloud Run pricing](https://cloud.google.com/run/pricing)
- [Cloud pricing comparison 2026-08 (Hetzner CX23)](https://kimmo.suominen.com/stuff/cpc-2026-08.txt)
- Fargate and load-balancer figures are estimates and weren't found in this search; check the AWS
  pricing pages.
