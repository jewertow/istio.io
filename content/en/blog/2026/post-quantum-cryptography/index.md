---
title: "Post-Quantum TLS in Istio: From the Edge to the Whole Mesh"
subtitle: "Hybrid key exchange for gateways today, and mesh-wide enforcement with COMPLIANCE_POLICY"
description: How to configure post-quantum key exchange on Istio gateways and across the entire mesh, and what the current implementation does and does not protect.
publishdate: 2026-12-11
attribution: "Jacek Ewertowski (Red Hat)"
keywords: [security,post-quantum,pqc,tls,mtls,compliance]
---

On December 2, 2026, the Office of the National Cyber Director, the NSA and CISA published a [joint statement on recent advances in cryptographic and cybersecurity capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities), prompted by frontier AI companies disclosing mathematical results that "impact the security of some cryptography currently in use". Alongside it, the NSA issued an advisory, *Immediate Actions to Push Toward Post-Quantum*, urging operators to accelerate their migration. The same day, nine of the largest technology companies — Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, and Oracle — [backed that guidance](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) in a statement of their own:

{{< quote >}}
We strongly support the guidance issued by the U.S. government urging organizations to move to the algorithms in the National Institute of Standards and Technology (NIST) Post-Quantum Cryptography (PQC) standards and to accelerate the migration as soon as possible. We are working to support organizations and governments in implementing this change across the internet.
{{< /quote >}}

Those two sentences are the whole statement, and they name no algorithms. The NSA advisory behind them is far more specific, and its second recommended action lands squarely on the subject of this post: upgrade servers to TLS 1.3 with approved post-quantum or hybrid key-exchange profiles, as defined in [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). That RFC, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, specifies exactly three hybrid groups, and marks precisely one of them as recommended: `X25519MLKEM768`. That is the algorithm this post is about, and it is the one Istio supports.

None of this is new as policy. [NIST IR 8547](https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography) set out the transition in October 2026, and Executive Order 14412 already required United States federal high-value systems to migrate key establishment by 2030 and signatures by 2031. What changed in December was the urgency. The older motivation still does most of the work, though, and it is usually called *harvest now, decrypt later*: an adversary who records your TLS sessions today can decrypt them years from now, once a cryptographically relevant quantum computer exists. Any traffic whose confidentiality must outlive the next decade is already exposed, which is why key establishment, and not signatures, is the part of the migration with a deadline attached.

If you run a service mesh, a large share of the TLS in your organization terminates in Istio. This post walks through what Istio does about it today: how much you already get without configuring anything, and how to turn that into an enforced guarantee across the whole mesh with the `COMPLIANCE_POLICY` environment variable. It also sets out plainly which parts of the problem Istio does not solve yet, so you can plan around them.

## What "post-quantum" means for TLS

A TLS handshake uses asymmetric cryptography for two different jobs, and the two jobs have very different risk profiles.

**Key establishment** decides the symmetric keys that encrypt the session. In TLS 1.3 this is an Elliptic Curve Diffie-Hellman exchange over a curve such as X25519 or P-256. This is the urgent problem. A recorded handshake plus a future quantum computer yields the session keys, and therefore the plaintext, retroactively.

**Authentication** is the signature on the server certificate, typically ECDSA or RSA. A quantum computer could forge certificates in the future, but it cannot retroactively forge a signature that was already verified in a session that already ended. This is a real problem with a later deadline.

Istio addresses the first one. The mechanism is `X25519MLKEM768`, a *hybrid* key exchange group that runs classical X25519 and [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) (standardized in FIPS 203, previously known as CRYSTALS-Kyber) side by side and mixes both shared secrets into the handshake. Hybrid is the deliberate choice here, not a transitional hack: the session stays secure as long as *either* primitive holds, so adopting it cannot make you worse off than classical X25519 even if a flaw is later found in ML-KEM.

That argument is less abstract than it sounds, because within a single week both halves picked up an asterisk, for entirely separate reasons.

On the classical side, the agencies' December statement refers to undisclosed discoveries that "impact the security of some cryptography currently in use", and [Anthropic and OpenAI confirmed](https://www.anthropic.com/news/joint-statement-cryptography) on December 5 that these are weaknesses "in some of the cryptography that protects the internet", deliberately withholding their methods. No algorithm has been named publicly and the official assessment is that there is no "immediate and widespread threat", so treat this as pressure of unknown magnitude on the cryptography you are running today, not as a break.

On the post-quantum side, Anthropic separately published [four lattice cryptography papers](https://github.com/anthropics/formal-math) on November 30, whose headline result is a quasi-polynomial-time quantum algorithm for module lattice problems — the mathematics underneath ML-KEM. That one is public, and it is explicitly *galactic*: the asymptotic bound improves, but at the parameter sets NIST standardized the attack costs vastly more than attacks we already knew about and could not run. Reviewing cryptographers recommended continuing the PQC migration unchanged. The two disclosures are unrelated to each other, and neither is a reason to delay.

What they jointly argue for is belt and braces. A hybrid group fails only if *both* primitives fail, which is exactly the property you want when the long-term confidence interval on each one has widened a little.

{{< tip >}}
If you operate National Security Systems, hybrid is not what applies to you. CNSA 2.0 specifies pure ML-KEM-1024 rather than a hybrid group. `X25519MLKEM768` is the general-internet profile, and it is what the vast majority of Istio deployments need.
{{< /tip >}}

What Istio does *not* do yet is post-quantum authentication. Istio's CA issues ECDSA workload certificates, and there is no option today to issue ML-DSA certificates. That is consistent with how the rest of the ecosystem is sequencing the migration, but it means "Istio with PQC enabled" should be read as "quantum-resistant key establishment", not "fully post-quantum".

## Getting a post-quantum client

Everything below depends on having a client that offers `X25519MLKEM768` in its ClientHello. This used to require a special build. It no longer does.

OpenSSL added native ML-KEM support in 3.5.0, released in April 2025, and any `curl` linked against it can negotiate the hybrid group. Check what you have:

{{< text bash >}}
$ openssl version
OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)
$ openssl list -kem-algorithms | grep MLKEM768
  X25519MLKEM768 @ default
  SecP256r1MLKEM768 @ default
{{< /text >}}

{{< text bash >}}
$ curl --version | head -1
curl 8.15.0 (x86_64-redhat-linux-gnu) libcurl/8.15.0 OpenSSL/3.5.9 zlib/1.3.1.zlib-ng libidn2/2.3.8 nghttp2/1.66.0
{{< /text >}}

If your distribution still ships an older OpenSSL, the [Open Quantum Safe](https://openquantumsafe.org/) project publishes a ready-made container image with a PQC-capable `curl`, which avoids building anything yourself:

{{< text bash >}}
$ podman run --rm -it -v ./certs/example.com.crt:/etc/certs/example.com.crt:z \
    docker.io/openquantumsafe/curl \
    curl -sS "https://httpbin.example.com/headers" \
    --curves X25519MLKEM768 --cacert /etc/certs/example.com.crt
{{< /text >}}

Browsers need no special treatment at all. Chrome has sent `X25519MLKEM768` by default since version 131 and Firefox since 132, so real user traffic to your gateway is very likely already hybrid.

## You may already have some of this

Before configuring anything, it is worth knowing what your mesh already does. Istio 1.32 ships Envoy 1.40, and Envoy 1.40 added `X25519MLKEM768` to its *default* ECDH curve list for non-FIPS builds. The practical effect is that a gateway with no post-quantum configuration whatsoever already negotiates the hybrid group with any client that offers it.

You can confirm that on any cluster in a few minutes. First install Istio:

{{< text bash >}}
$ istioctl install --set profile=demo -y
✔ Istio core installed
✔ Istiod installed
✔ Egress gateways installed
✔ Ingress gateways installed
✔ Installation complete
{{< /text >}}

The Kubernetes Gateway API CRDs are not present on most clusters, so install them if they are missing:

{{< text bash >}}
$ kubectl get crd gateways.gateway.networking.k8s.io &> /dev/null || \
  { kubectl kustomize "github.com/kubernetes-sigs/gateway-api/config/crd?ref={{< k8s_gateway_api_version >}}" | kubectl apply -f -; }
{{< /text >}}

Deploy the `httpbin` sample as a backend:

{{< text bash >}}
$ kubectl apply -f @samples/httpbin/httpbin.yaml@
serviceaccount/httpbin created
service/httpbin created
deployment.apps/httpbin created
{{< /text >}}

A TLS listener needs a certificate, so generate a self-signed one and load it into a secret:

{{< text bash >}}
$ openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -subj '/CN=httpbin.example.com' -addext 'subjectAltName=DNS:httpbin.example.com' \
    -keyout tls.key -out tls.crt
$ kubectl create -n istio-system secret tls httpbin-credential --key=tls.key --cert=tls.crt
secret/httpbin-credential created
{{< /text >}}

Now the gateway itself. Note that there is nothing post-quantum in this configuration; it is an ordinary TLS-terminating gateway:

{{< text bash >}}
$ kubectl apply -f - <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: pqc
  namespace: istio-system
spec:
  gatewayClassName: istio
  listeners:
  - name: https
    port: 443
    protocol: HTTPS
    tls:
      mode: Terminate
      certificateRefs:
      - name: httpbin-credential
    allowedRoutes:
      namespaces:
        from: All
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: httpbin
  namespace: default
spec:
  parentRefs:
  - name: pqc
    namespace: istio-system
  hostnames:
  - httpbin.example.com
  rules:
  - backendRefs:
    - name: httpbin
      port: 8000
EOF
gateway.gateway.networking.k8s.io/pqc created
httproute.gateway.networking.k8s.io/httpbin created
{{< /text >}}

Wait for the gateway deployment, then forward a local port to it. Port forwarding keeps this reproducible on clusters with no load balancer, such as kind:

{{< text bash >}}
$ kubectl -n istio-system rollout status deploy/pqc-istio
$ kubectl -n istio-system port-forward svc/pqc-istio 8443:443 &
{{< /text >}}

Now send a request with the post-quantum client from the previous section:

{{< text bash >}}
$ curl -sS -o /dev/null -w "HTTP %{http_code}\n" \
    --resolve httpbin.example.com:8443:127.0.0.1 --cacert tls.crt \
    --curves X25519MLKEM768 https://httpbin.example.com:8443/get
HTTP 200
{{< /text >}}

`openssl s_client` shows what was actually negotiated:

{{< text bash >}}
$ openssl s_client -connect 127.0.0.1:8443 -servername httpbin.example.com \
    -CAfile tls.crt -groups X25519MLKEM768 -tls1_3 </dev/null 2>/dev/null \
    | grep -E "Protocol:|group:|Verify return"
Negotiated TLS1.3 group: X25519MLKEM768
Protocol: TLSv1.3
Verify return code: 0 (ok)
{{< /text >}}

Classical clients keep working against that same gateway, because the default is a list rather than a single value. Repeating the test with `-groups X25519` or `-groups P-256` also succeeds.

This reframes what the rest of this post is for. On a recent Istio you are usually not *enabling* post-quantum key exchange at the edge; opportunistic hybrid is already happening. What configuration buys you is the ability to **require** it, so that a classical-only client is refused rather than quietly downgraded, and the ability to extend it to the mesh-internal paths that Envoy's defaults do not govern on their own.

{{< tip >}}
This also means your first action should be a measurement, not a change. Point a post-quantum client at your existing gateways and see what they negotiate today.
{{< /tip >}}

## Enforcing PQC with `COMPLIANCE_POLICY`

One mechanism in Istio turns that default offer into a requirement and reaches the rest of the mesh: the `pqc` value of the `COMPLIANCE_POLICY` environment variable, added in Istio 1.27 alongside the existing `fips-140-2` and `fips-140-3` values.

`COMPLIANCE_POLICY` is not a default that users can override. It is applied last, after all user configuration, and it clamps every TLS context Istio generates to:

* TLS 1.3 as the minimum protocol version,
* the cipher suites `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`,
* `X25519MLKEM768` as the only key exchange group.

That clamp reaches every TLS path in the mesh:

| Use case | `COMPLIANCE_POLICY=pqc` |
| --- | --- |
| External clients connecting to an ingress gateway | enforce |
| An egress gateway originating TLS to an external service | enforce |
| Sidecar-to-sidecar mTLS | enforce |
| Ambient: HBONE mTLS between ztunnels and waypoints | enforce |
| Proxies connecting to istiod, and istiod's own webhooks | enforce |

The `MeshConfig` and `Gateway` TLS fields cannot reach most of that list. They apply to everything *except* `ISTIO_MUTUAL`, and `meshConfig.meshMTLS`, which does cover in-mesh mTLS, explicitly does not respect ECDH curves. That is a deliberate design decision rather than an oversight: the cryptographic parameters of mesh mTLS belong to the mesh, not to the user. Since Envoy already offers the hybrid group at your gateways without any configuration, those fields have little left to contribute, and they are not covered here.

Ambient deserves particular attention, because the data plane is split. Waypoints are Envoy and take their TLS parameters from istiod over xDS, but ztunnel terminates HBONE mTLS in its own Rust stack, which istiod cannot configure. No amount of `MeshConfig` reaches it. The only thing that does is `COMPLIANCE_POLICY`, set on ztunnel itself in addition to istiod.

### Enabling it in sidecar mode

Set the variable on istiod. The sidecar injection template propagates it automatically to every injected proxy and to injected gateways, so there is nothing to configure per workload:

{{< text bash >}}
$ helm upgrade istiod istio/istiod -n istio-system --reuse-values \
    --set env.COMPLIANCE_POLICY=pqc
{{< /text >}}

Or, with `istioctl`:

{{< text bash >}}
$ istioctl install --set values.pilot.env.COMPLIANCE_POLICY=pqc
{{< /text >}}

Then restart your workloads so the proxies pick up the new environment variable:

{{< text bash >}}
$ kubectl rollout restart deployment -n <your-namespace>
{{< /text >}}

### Enabling it in ambient mode

In ambient mode, ztunnel terminates HBONE mTLS in its own Rust TLS stack, which istiod cannot reconfigure over xDS. The variable therefore has to be set on ztunnel as well:

{{< text bash >}}
$ helm upgrade istiod istio/istiod -n istio-system --reuse-values \
    --set env.COMPLIANCE_POLICY=pqc
$ helm upgrade ztunnel istio/ztunnel -n istio-system --reuse-values \
    --set env.COMPLIANCE_POLICY=pqc
{{< /text >}}

Or, in a single `istioctl` invocation:

{{< text bash >}}
$ istioctl install --set profile=ambient \
    --set values.pilot.env.COMPLIANCE_POLICY=pqc \
    --set values.ztunnel.env.COMPLIANCE_POLICY=pqc
{{< /text >}}

Forgetting the ztunnel half is the single most common mistake with this feature. The mesh keeps working, because ztunnel simply continues using its classical defaults, so nothing visibly breaks to tell you that your node-to-node traffic is not post-quantum.

### Verifying

Dump the inbound listener of any injected workload and look at the `tlsParams` that istiod generated for it:

{{< text bash >}}
$ istioctl proxy-config listener deploy/httpbin --port 15006 -o json \
    | jq -r '[.. | .tlsParams? | select(. != null)] | first'
{
  "tlsMinimumProtocolVersion": "TLSv1_3",
  "tlsMaximumProtocolVersion": "TLSv1_3",
  "cipherSuites": [
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384"
  ],
  "ecdhCurves": [
    "X25519MLKEM768"
  ]
}
{{< /text >}}

The cipher suite names look like TLS 1.2 names, which is confusing at first glance. They are the OpenSSL-style spellings that Envoy's TLS library maps onto the TLS 1.3 suites `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. Istio sets them explicitly because Envoy builds that use OpenSSL need them spelled out; combined with `tlsMinimumProtocolVersion: TLSv1_3`, the effective result is the two AES-GCM suites named in the policy.

Your gateways are covered by the same policy, and this is where you can see it override Envoy’s default three-curve list down to a single entry:

{{< text bash >}}
$ istioctl proxy-config listener deploy/istio-ingressgateway.istio-system -o json \
    | jq -r '[.. | .tlsParams? | select(. != null)] | first | .ecdhCurves'
[
  "X25519MLKEM768"
]
{{< /text >}}

Then confirm the handshake from outside the cluster. The positive test proves less than it looks, because an unconfigured gateway produces the same result:

{{< text bash >}}
$ openssl s_client -connect "$INGRESS_HOST:443" -servername httpbin.example.com \
    -CAfile certs/example.com.crt -groups X25519MLKEM768 -tls1_3 </dev/null 2>/dev/null \
    | grep -E "Protocol:|group:|Verify return"
Negotiated TLS1.3 group: X25519MLKEM768
Protocol: TLSv1.3
Verify return code: 0 (ok)
{{< /text >}}

The negative test is the one that tells you enforcement is actually in force. A client offering only classical groups must now be refused:

{{< text bash >}}
$ openssl s_client -connect "$INGRESS_HOST:443" -servername httpbin.example.com \
    -CAfile certs/example.com.crt -groups X25519:P-256 -tls1_3 </dev/null 2>&1 | grep -i alert
...:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:...:SSL alert number 40
{{< /text >}}

That handshake failure is exactly what a client without post-quantum support will experience in production. Run it before you believe the policy did anything.

## Things to check before you enforce mesh-wide

`COMPLIANCE_POLICY=pqc` is marked experimental, and it is a strict policy applied to a lot of connections at once. A few consequences are worth knowing in advance rather than discovering during a rollout.

**It hardens your edge too, whether you want that or not.** Because the policy also governs gateway downstream TLS, every external client that cannot negotiate `X25519MLKEM768` will be rejected. There is no way to keep a permissive edge while enforcing the policy inside the mesh: the policy is applied after all user configuration, so any `ecdhCurves` you set on a `Gateway` or in `meshConfig.tlsDefaults` is overridden. If you cannot afford to turn away classical clients at ingress, you cannot use this policy yet.

**Your Kubernetes control plane has to keep up.** istiod serves its admission webhooks and its xDS endpoint over Go TLS, and the policy restricts those listeners to `X25519MLKEM768` too. For webhook calls, the API server is the TLS client, so it has to offer the group. Go only started sending an `X25519MLKEM768` key share by default in Go 1.24, so an API server built with an older Go toolchain will fail the handshake. Istio's own integration tests for this feature skip on clusters older than Kubernetes 1.34, which is a good lower bound to hold yourself to.

**Check how your ztunnel was built.** The default ztunnel build uses `aws-lc-rs` and supports the hybrid group out of the box. Builds that use the OpenSSL backend, which some distributions prefer for certification reasons, need OpenSSL 3.5.0 or newer both at compile time and at run time. If that requirement is not met, ztunnel deliberately panics at startup rather than silently falling back to classical cryptography.

**Upgrade before you enforce.** Every component that participates in in-mesh mTLS must be running 1.27 or later before you turn the policy on; in ambient mode that includes ztunnel on every node. Mixed-version meshes will see handshake failures between upgraded and non-upgraded proxies.

**PQC and FIPS are currently exclusive.** `COMPLIANCE_POLICY` holds a single value, so you cannot ask for `fips-140-3` and `pqc` at the same time. `fips-140-3` restricts key agreement to P-256 and P-384, which rules out ML-KEM entirely. If you operate under a FIPS mandate today, that constraint, not Istio, is what blocks your PQC migration, and it will ease as validated modules for FIPS 203 become available.

**Setting the policy is not the same as being compliant.** As the flag's own documentation says, the control plane setting is necessary but not sufficient. Claiming compliance also requires validated cryptographic modules in the data plane.

## What is still missing

Being clear about the gaps is more useful than overstating the coverage:

* **No post-quantum authentication.** Workload certificates are ECDSA. ML-DSA certificates are not an option in Istio today, and the wider PKI ecosystem is only starting to support them.
* **No per-workload granularity.** `COMPLIANCE_POLICY` is a control-plane-wide switch. You cannot enforce PQC for one namespace and leave another alone. It is all of the mesh or none of it.
* **Only one PQC group.** `X25519MLKEM768` is the single hybrid group Istio accepts. Other combinations such as `SecP256r1MLKEM768` are not currently in Istio's list of valid ECDH curves.
* **Larger handshakes.** The ML-KEM-768 key share alone is 1,184 bytes, which pushes a hybrid ClientHello past a single packet. This is harmless over TCP, but it can cost an extra round trip for QUIC because of anti-amplification limits, and very old middleboxes have been known to choke on it.

## A suggested migration path

A low-risk order:

1. **Measure what you already have.** Point a post-quantum client at your gateways. On Istio 1.32 you will probably find the hybrid group is already being negotiated, which means your edge exposure is smaller than you assumed and the remaining work is mesh-internal.
1. **Inventory.** Work out which of your TLS connections carry data that must stay confidential beyond 2035. Those are the ones with a real harvest-now-decrypt-later exposure, and they justify going first.
1. **Check the prerequisites for the compliance policy.** Kubernetes 1.34 or newer, every mesh component on Istio 1.27 or later including ztunnel on every node, and a ztunnel build that can do the hybrid group. If all of that is already true, skip to the enforcement step.
1. **Find out who would break.** Before requiring post-quantum key exchange anywhere, identify clients and upstreams that never negotiate it. This is the step that decides whether enforcement is safe, and no amount of configuration substitutes for it.
1. **Enforce with `COMPLIANCE_POLICY=pqc`.** Do it in a non-production mesh first, and set it on ztunnel as well as istiod if you run ambient. Until you can, you are not without protection: the default hybrid offer still gives you post-quantum key exchange with every capable peer. What you lack is the guarantee.
1. **Revisit signatures later.** Keep an eye on ML-DSA support in the CA and in the broader certificate ecosystem; that is the next phase, and it is not one you can complete inside Istio alone.

The deadlines in NIST IR 8547 are years away, but harvest-now-decrypt-later means the clock on *today's* traffic has already started. The encouraging part is that Istio has done much of the first step for you: on a recent version your gateways are already negotiating hybrid key exchange with capable clients. Turning that from a default into a guarantee, and extending it to the traffic inside your mesh, is a single environment variable away.

## Further reading

* [ONCD, NSA and CISA: joint statement on recent advances in cryptographic and cybersecurity capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
* [Industry joint statement on the transition to post-quantum cryptography](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
* [RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
* [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography)
* [Istio 1.27 change notes: the PQC compliance policy](/news/releases/1.27.x/announcing-1.27/change-notes/)
* [Envoy: enable X25519MLKEM768 in default ECDH curves](https://github.com/envoyproxy/envoy/pull/47225)
* [Quantum-secure gateways in Red Hat OpenShift Service Mesh 3.2](https://developers.redhat.com/articles/2025/12/18/quantum-secure-gateways-openshift-service-mesh)
