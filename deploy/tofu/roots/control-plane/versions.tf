# Root control-plane: Kubernetes for Z3, evidence and backup buckets with
# retention locks, and the administration DNS names, in the control-plane
# account (own state, own credentials). It never creates anything that can
# reach the farm, twins or sensors: Z3 never initiates towards Z0-Z2.
terraform {
  required_version = "~> 1.13.0"
  required_providers {
    scaleway = {
      source  = "scaleway/scaleway"
      version = "2.94.1"
    }
  }
  # Remote state in an S3-compatible bucket of this boundary's own account;
  # configured with -backend-config=backend.hcl (see backend.hcl.example).
  backend "s3" {}

  # State and plans are encrypted client-side; the passphrase comes from the
  # secret store through TF_VAR_state_passphrase (deploy/tofu/README.md).
  encryption {
    key_provider "pbkdf2" "state" {
      passphrase = var.state_passphrase
    }
    method "aes_gcm" "state" {
      keys = key_provider.pbkdf2.state
    }
    state {
      method   = method.aes_gcm.state
      enforced = true
    }
    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}

variable "state_passphrase" {
  description = "State encryption passphrase, from the secret store (never in a file)."
  type        = string
  sensitive   = true
  validation {
    condition     = length(var.state_passphrase) >= 32
    error_message = "Use a passphrase of at least 32 characters from the secret store."
  }
}
