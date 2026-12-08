#!/usr/bin/env bash
# 04 - Trazabilidad: CloudTrail multirregión con validación de integridad, bucket privado y cifrado
set -euo pipefail
source "$(dirname "$0")/vars.sh"
export AWS_DEFAULT_REGION="$AWS_REGION"
ACCOUNT_ID="${ACCOUNT_ID:-$(aws sts get-caller-identity --query Account --output text)}"; save ACCOUNT_ID "$ACCOUNT_ID"
BUCKET="inka-g${GRUPO}-cloudtrail-${ACCOUNT_ID}"

if [[ "$AWS_REGION" == "us-east-1" ]]; then
  aws s3api create-bucket --bucket "$BUCKET" >/dev/null
else
  aws s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration LocationConstraint="$AWS_REGION" >/dev/null
fi
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$BUCKET" --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'

cat > /tmp/trail-policy.json <<JSON
{"Version":"2012-10-17","Statement":[
 {"Sid":"AWSCloudTrailAclCheck","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},
  "Action":"s3:GetBucketAcl","Resource":"arn:aws:s3:::${BUCKET}"},
 {"Sid":"AWSCloudTrailWrite","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},
  "Action":"s3:PutObject","Resource":"arn:aws:s3:::${BUCKET}/AWSLogs/${ACCOUNT_ID}/*",
  "Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control"}}},
 {"Sid":"DenyInsecureTransport","Effect":"Deny","Principal":"*","Action":"s3:*",
  "Resource":["arn:aws:s3:::${BUCKET}","arn:aws:s3:::${BUCKET}/*"],
  "Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}
JSON
aws s3api put-bucket-policy --bucket "$BUCKET" --policy file:///tmp/trail-policy.json

aws cloudtrail create-trail --name "${TAG}-trail" --s3-bucket-name "$BUCKET" \
  --is-multi-region-trail --enable-log-file-validation --include-global-service-events >/dev/null
aws cloudtrail start-logging --name "${TAG}-trail"
save TRAIL_NAME "${TAG}-trail"
aws cloudtrail get-trail-status --name "${TAG}-trail" --query '{Logging:IsLogging,Ultimo:LatestDeliveryTime}'
echo "Prueba en vivo: aws cloudtrail lookup-events --max-results 5 --lookup-attributes AttributeKey=EventName,AttributeValue=AuthorizeSecurityGroupIngress"
