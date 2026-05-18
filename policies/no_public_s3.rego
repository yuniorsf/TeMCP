package terraform.authz

import rego.v1

# Deny any plan that creates or updates an S3 bucket with public ACL.
violations contains msg if {
    some rc in input.resource_changes
    rc.change.actions[_] in {"create", "update"}
    rc.type == "aws_s3_bucket"
    rc.change.after.acl == "public-read"
    msg := sprintf("S3 bucket %q must not have acl=public-read", [rc.address])
}

violations contains msg if {
    some rc in input.resource_changes
    rc.change.actions[_] in {"create", "update"}
    rc.type == "aws_s3_bucket_acl"
    rc.change.after.acl in {"public-read", "public-read-write", "authenticated-read"}
    msg := sprintf("S3 bucket ACL %q uses a public canned ACL (%s)", [rc.address, rc.change.after.acl])
}
