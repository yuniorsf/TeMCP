package terraform.authz

import rego.v1

# Deny EBS volumes without encryption.
violations contains msg if {
    some rc in input.resource_changes
    rc.change.actions[_] in {"create", "update"}
    rc.type == "aws_ebs_volume"
    not rc.change.after.encrypted
    msg := sprintf("EBS volume %q must have encryption enabled", [rc.address])
}

# Deny RDS instances without storage encryption.
violations contains msg if {
    some rc in input.resource_changes
    rc.change.actions[_] in {"create", "update"}
    rc.type == "aws_db_instance"
    not rc.change.after.storage_encrypted
    msg := sprintf("RDS instance %q must have storage_encrypted=true", [rc.address])
}

# Deny S3 buckets without server-side encryption configured.
violations contains msg if {
    some rc in input.resource_changes
    rc.change.actions[_] in {"create", "update"}
    rc.type == "aws_s3_bucket"
    not rc.change.after.server_side_encryption_configuration
    msg := sprintf("S3 bucket %q must have server-side encryption configured", [rc.address])
}
