# A three-node Kubernetes cluster on your own computer, plus the autoscaler. Nothing here costs money.
terraform {
  required_version = ">= 1.6"
  required_providers {
    kind = { source = "tehcyx/kind", version = "0.13.0" }
    helm = { source = "hashicorp/helm", version = "3.3.0" }
  }
}

variable "name" {
  description = "Cluster name"
  type        = string
  default     = "triage"
}

variable "port" {
  description = "Port on this computer that reaches the web service"
  type        = number
  default     = 8088
}

resource "kind_cluster" "this" {
  name           = var.name
  node_image     = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
  wait_for_ready = true

  kind_config {
    kind        = "Cluster"
    api_version = "kind.x-k8s.io/v1alpha4"

    node {
      role = "control-plane"
      extra_port_mappings {
        container_port = 30080
        host_port      = var.port
        listen_address = "127.0.0.1" # not reachable from the network
      }
    }
    node { role = "worker" }
    node { role = "worker" }
  }
}

provider "helm" {
  kubernetes = {
    host                   = kind_cluster.this.endpoint
    client_certificate     = kind_cluster.this.client_certificate
    client_key             = kind_cluster.this.client_key
    cluster_ca_certificate = kind_cluster.this.cluster_ca_certificate
  }
}

resource "helm_release" "keda" {
  name             = "keda"
  repository       = "https://kedacore.github.io/charts"
  chart            = "keda"
  version          = "2.21.2"
  namespace        = "keda"
  create_namespace = true
  wait             = true
  timeout          = 300
}

output "context" {
  value = "kind-${kind_cluster.this.name}"
}
