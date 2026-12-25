# Use AWS KMS asymmetric HSM keys with Brigalow

Brigalow supports AWS KMS asymmetric signing keys (`RSA_3072` and `ECC_NIST_P256`) as a production hardware-backed key backend alongside PKCS#11 HSMs and Azure Key Vault Premium HSMs. Private key material never leaves AWS KMS; Brigalow never exports keys and never falls back to software keys.

> **Honest scope note:** Using AWS KMS does not make your deployment publicly trusted, FIPS-certified, or compliant with any framework. Certificate trust depends on the certificate authority whose chain you import, and compliance depends on your overall AWS account, IAM, logging, and endpoint controls.

## 1. Create asymmetric signing keys in AWS KMS

Create immutable, HSM-generated asymmetric `SIGN_VERIFY` keys (never `EXTERNAL` / imported key material):

```bash
# Release / Authenticode / Office macro signing key (RSA 3072)
aws kms create-key \
  --region ap-southeast-2 \
  --key-spec RSA_3072 \
  --key-usage SIGN_VERIFY \
  --origin AWS_KMS \
  --description "Brigalow release signing key"

# Dedicated attestation or audit checkpoint key (NIST P-256)
aws kms create-key \
  --region ap-southeast-2 \
  --key-spec ECC_NIST_P256 \
  --key-usage SIGN_VERIFY \
  --origin AWS_KMS \
  --description "Brigalow audit checkpoint key"
```

Record the immutable **Key ID** (UUID) or full **Key ARN** (`arn:aws:kms:<region>:<account>:key/<uuid>`). Brigalow deliberately rejects mutable `alias/...` names and cross-region ARNs.

## 2. Grant least-privilege IAM permissions

Attach an IAM role (ECS task role, EKS Pod Identity / IRSA, or EC2 instance profile with IMDSv2) with ONLY these actions scoped to the exact key ARNs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "kms:DescribeKey",
        "kms:GetPublicKey",
        "kms:Sign"
      ],
      "Resource": [
        "arn:aws:kms:ap-southeast-2:123456789012:key/<signing-key-id>"
      ]
    }
  ]
}
```

Never grant `kms:CreateKey`, `kms:ScheduleKeyDeletion`, `kms:PutKeyPolicy`, or `kms:ImportKeyMaterial` to the Brigalow server runtime role. Do not store static AWS access keys in `brigalow.toml`; Brigalow refuses secrets in TOML and reads short-lived credentials from the standard AWS container credentials endpoint (loopback/link-local only), environment variables, or EC2 IMDSv2.

## 3. Configure `brigalow.toml`

```toml
mode = "production"
backend = "aws_kms"
backend_id = "aws-kms-ap-southeast-2"

[aws_kms]
region = "ap-southeast-2"
fips = false # set true only in regions with AWS KMS FIPS endpoints (e.g. us-east-1)

[[aws_kms.bindings]]
id = "<brigalow-key-uuid>"
org = "<organisation-uuid>"
project = "<project-uuid>"
purpose = "release"
key_id = "arn:aws:kms:ap-southeast-2:123456789012:key/<kms-key-uuid>"
```

Startup validation fails closed if any bound key is disabled, scheduled for deletion, not `SIGN_VERIFY`, not `RSA_3072` or `ECC_NIST_P256`, or has `Origin = EXTERNAL`. Every signature returned by AWS KMS is cryptographically self-verified against the key's SPKI before Brigalow commits or returns it.

## 4. Register the key, sign a CSR, and import the certificate

A **Key Custodian** opens **Keys** in the Brigalow web UI (or calls `POST /v1/orgs/{org}/projects/{project}/keys/remote`), selects the configured remote key UUID, generates a PKCS#10 CSR signed inside AWS KMS, submits the CSR to your private or external CA, imports the issued PEM certificate chain, and activates the key.

## 5. Signed audit checkpoints with AWS KMS

Configure a separate, dedicated KMS key binding in an operator-only `brigalow-audit.toml` (never register this UUID as a signing key in Brigalow; both `brigalow-audit` and PostgreSQL enforce that signing keys cannot be reused for audit checkpoints):

```bash
brigalow-audit init \
  --output audit-key \
  --remote-key <dedicated-audit-key-uuid> \
  --org <organisation-uuid> \
  --project <project-uuid>

brigalow-audit checkpoint \
  --org <organisation-uuid> \
  --key audit-key/audit-key.json \
  --output checkpoint-001

brig audit verify checkpoint-001/audit.jsonl \
  --checkpoint checkpoint-001/checkpoint.json \
  --public-key audit-key/audit-public.der
```
