# browser.tf — the browser pool: a shared headless-Chromium service agents
# drive through the audited browser door. Browserless (the same image the
# browser-pool box proved live) fetches/renders/automates pages on request;
# the pod is STATELESS (every request a fresh session — sealed-profile
# borrowing is a later design, not this). The shared token arrives as
# TF_VAR_browser_token (runner-injected env, never argv/tfvars) — the SAME
# value the browser door's credential carries, so the door and the pool never
# drift. The NodePort rides the k3s node's LAN address (the litellm 31400
# pattern — LAN-trusted, nothing at the edge); the AUDIT lives in the door:
# every agent exec through browser-pool names agent/session in the runner's
# audit log.

variable "browser_token" {
  type      = string
  sensitive = true
  default   = ""
}

resource "kubernetes_manifest" "browser_namespace" {
  manifest = {
    apiVersion = "v1"
    kind       = "Namespace"
    metadata   = { name = "browser" }
  }
}

resource "kubernetes_manifest" "browser_token_secret" {
  depends_on = [kubernetes_manifest.browser_namespace]
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    metadata   = { name = "browser-token", namespace = "browser" }
    type       = "Opaque"
    data       = { "token" = base64encode(var.browser_token) }
  }
}

resource "kubernetes_manifest" "browser_deploy" {
  depends_on = [kubernetes_manifest.browser_token_secret]
  # The live pool's readinessProbe was patched in place (the CDP round-trip
  # fix); without force_conflicts that kubectl-patch's field ownership blocks
  # every apply with a field-manager conflict. Force terraform to own it.
  field_manager {
    force_conflicts = true
  }
  manifest = {
    apiVersion = "apps/v1"
    kind       = "Deployment"
    metadata   = { name = "browserless", namespace = "browser" }
    spec = {
      replicas = 1
      selector = { matchLabels = { app = "browserless" } }
      template = {
        metadata = { labels = { app = "browserless" } }
        spec = {
          containers = [{
            name  = "browserless"
            image = "ghcr.io/browserless/chromium:latest"
            ports = [{ containerPort = 3000 }]
            env = [
              # Browserless v2's TOKEN protects every route (the librem box's
              # proven posture); the door's credential carries the same value.
              { name = "TOKEN", valueFrom = { secretKeyRef = { name = "browser-token", key = "token" } } },
              # Workers shed on their own timeout instead of a hard mem kill.
              { name = "TIMEOUT", value = "60000" },
              { name = "CONCURRENT", value = "3" },
            ]
            resources = {
              requests = { memory = "512Mi", cpu = "250m" }
              # Sized for a 3-worker pile on heavy pages (~2.7Gi measured
              # live): the default k3s guest ships 4Gi (the pool is core —
              # the browser needs real room, not a squeeze), with the node's
              # remaining room for caddy/the agent pods. A smaller override
              # node must size this limit down with its own memory.
              limits   = { memory = "3Gi" }
            }
            readinessProbe = {
              # CDP round-trip, not TCP/HTTP: browserless v2 auth-protects
              # every route (the TOKEN), and a bare TCP check false-greens a
              # wedged browser (the browser-pool doctrine: only a real
              # create→attach→evaluate round-trip is an honest check). The
              # probe runs in the container with the same TOKEN env.
              exec = {
                command = ["/bin/sh", "-c", "node -e 'const W=require(\"ws\"),t=process.env.TOKEN;let tid=null;const w=new W(\"ws://127.0.0.1:3000/?token=\"+t);const die=setTimeout(()=>process.exit(1),8000);w.on(\"open\",()=>w.send(JSON.stringify({id:1,method:\"Target.createTarget\",params:{url:\"about:blank\"}})));w.on(\"message\",m=>{try{const j=JSON.parse(m); if(j.id===1&&j.result&&j.result.targetId){tid=j.result.targetId;w.send(JSON.stringify({id:2,method:\"Target.attachToTarget\",params:{targetId:tid,flatten:true}}));} else if(j.id===2&&j.result&&j.result.sessionId){w.send(JSON.stringify({id:3,method:\"Runtime.evaluate\",params:{expression:\"1+1\"},sessionId:j.result.sessionId}));} else if(j.id===3&&j.result&&j.result.result&&j.result.result.value===2){if(tid)w.send(JSON.stringify({id:4,method:\"Target.closeTarget\",params:{targetId:tid}}));setTimeout(()=>process.exit(0),250);} else if([1,2,3].includes(j.id))process.exit(1);}catch(e){}});'"]
              }
              periodSeconds       = 30
              failureThreshold    = 2
              initialDelaySeconds = 15
              successThreshold    = 1
              timeoutSeconds      = 8
            }
          }]
        }
      }
    }
  }
}

resource "kubernetes_manifest" "browser_service" {
  depends_on = [kubernetes_manifest.browser_deploy]
  manifest = {
    apiVersion = "v1"
    kind       = "Service"
    metadata   = { name = "browserless", namespace = "browser" }
    spec = {
      type     = "NodePort"
      selector = { app = "browserless" }
      ports = [{
        port       = 3000
        targetPort = 3000
        nodePort   = 31401
      }]
    }
  }
}
