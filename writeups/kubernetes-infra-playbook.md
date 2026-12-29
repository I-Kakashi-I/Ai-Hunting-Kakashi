# Kubernetes / infrastructure hunting playbook

Source: NahamSec, "I Almost Missed This Kubernetes Vulnerability"
(https://www.youtube.com/watch?v=DhdJBwVZp5M), summarized 2026-12-28.
Authorized testing only: own accounts/targets/lab, stop at first confirmation.

## Core lesson
Infrastructure surfaces most web hunters skip are where P1s hide.
If you run the stack at work (Kubernetes, Docker, Jenkins, Argo CD,
Grafana, Terraform), you know its weak configurations better than a
generalist hunter. Play on your own field.

## Where to look
- Kubernetes API server and dashboard exposure, weak/anonymous auth
- Subdomains hinting at infra: k8s, kubernetes, grafana, prometheus,
  argocd, jenkins, vault, consul, etcd, docker, registry
- Service account tokens leaked in pods, logs, error pages, or via SSRF
  to cloud/cluster metadata
- Internal tools trusting the network: no auth, default credentials,
  or auth only on the UI while the API is open
- Container registries with anonymous pull/push, image layers with secrets

## Proof ladder (stop at first confirmation)
1. Service identified and reachable in scope
2. Unauthenticated or low-privilege read of non-public data
   (namespaces, pods, secrets names only — do not dump secret values)
3. Token or credential that demonstrably works against your own
   test resource, or cross-tenant reach

## False-positive traps
- Login page exists does not mean weak auth; prove access
- Version banner alone is not a finding
- Your own tenant's resources are expected; the bug is crossing
  into another tenant or the control plane

## Chain opportunities
- SSRF -> metadata -> service account token -> cluster API
- Exposed Grafana/Prometheus -> datasource credentials -> internal DB
- Jenkins/Argo CD -> build secrets -> production access

## Apply to
Cloud/infra programs (Aiven-like), SaaS with exposed ops tooling,
any scope including wildcard subdomains.
