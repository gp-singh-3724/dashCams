terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = var.tags
  }
}

# Backups of the credential table are copied here. See modules/data for why a
# cross-region copy is worth having even though device firmware makes the
# primary region effectively permanent.
provider "aws" {
  alias  = "dr"
  region = var.dr_region == "" ? var.region : var.dr_region

  default_tags {
    tags = var.tags
  }
}
