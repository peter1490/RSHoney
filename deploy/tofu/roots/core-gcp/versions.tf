# Root core-gcp: the data-plane boundary (farm, and optionally a twin host and
# the fetch egress) and the administration path (bastion) on Google Cloud, in a
# project of its own, with its own state and credentials.
terraform {
  required_version = "~> 1.13.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "8.12.0"
    }
  }
  # Remote state in a Cloud Storage bucket of this boundary's own project;
  # configured with -backend-config=backend.hcl (see backend.hcl.example).
  backend "gcs" {}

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
