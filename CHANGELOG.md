## 0.44.0
* Allowed Clumio to manage the S3 event sources that forward bucket events to Clumio for S3 continuous backup.
* Removed the permission for the customer event rule to deliver events directly to the Clumio event queues.
* Limited the S3 event rule permissions to the module region and the event bus permissions to the Clumio account.
* Used the AWS partition of the account in the S3 restore copy permissions.
* Allowed Clumio restore to create the RDS service-linked role in an account that has never used RDS.
* Updated the RDS protection version to 23.3 and the S3 protection version to 9.4.

## 0.43.0
* Allowed Clumio restore to create grants on customer managed KMS keys through AWS services such as EC2.
* Updated the EBS protection version to 27.2.

## 0.42.1
* Changed the Clumio provider version required to >=0.22.0, <0.26.0.

## 0.42.0
* Added the S3 Tables bucket maintenance configuration and tagging permissions for Iceberg on S3 Tables.

## 0.41.0
* Added region short names for af-south-1, ap-east-2, ap-south-2, ap-southeast-3 through ap-southeast-7, ca-west-1, eu-south-1, il-central-1, me-central-1, and mx-central-1.

## 0.40.0
* Allowed the customer event rule to deliver events directly to the Clumio event queues.
* Added input validation for the account, region, and Clumio account variables and marked `clumio_token` and `role_external_id` as sensitive.
* Pinned the AWS and time providers and set the minimum Terraform version to 1.0.
* Changed the Clumio provider version required to >=0.22.0, <0.25.0.

## 0.39.0
* Added Glue column statistics and S3 bucket location permissions for Iceberg on AWS Glue.
* Restricted the tag-change event rule to the resource types of the enabled data sources.
* Changed the Clumio provider version required to >=0.22.0, <0.24.0.
* Marked the API token variable in the example as sensitive.

## 0.38.3
* Improved documentation for module variables.

## 0.38.2
* Changed the Clumio provider version required to >=0.21.0, <0.23.0.

## 0.38.1
* Changed the Clumio provider version required to >=0.20.0, <0.22.0.

## 0.38.0
* Improved RDS restore support for validating and restoring parameter group configurations.
* Tightened S3 continuous backup role trust conditions.
* Added required S3 Tables tag permissions for Iceberg on S3 Tables.
* Reduced Iceberg backup bucket-listing permissions.
* Changed the Clumio provider version required to >=0.19.0, <0.21.0.

## 0.37.1
* Updated version constraint for the module

## 0.37.0
* Added `iam_entities_identifier` variable with a max 36-character validation constraint
* Updated IAM policy and role names across all templates to prefix names with the custom identifier when provided, falling back to token-based naming otherwise
* Updated configuration versions to latest

## 0.36.0
* Added a deny list to passRole permission such that customer can choose to block access to specified roles.
* Removed ClumioIAMRolePolicy for DynamoDB which is no longer needed.
* Added granular permissions for KMS key root account access.
* Changed the Clumio provider version required to >=0.17.0, <0.19.0.

## 0.35.2
* Added CW tag events for S3.
* Broadened the scope of the Security group.

## 0.35.1
Fixed version constraint for the module

## 0.35.0
Added support for Iceberg asset types

## 0.34.0
Added separate inventory policy for AWS backup following CFT
Added Recycle bin ingestor
Separated DynamoDB/RDS backup and restore IAM policy
Reclaimed required permission for S3 restore
Fixed misspell in EC2MSSQL

## 0.33.1
Changed the Clumio provider version required to >=0.14.0, <0.16.0.

## 0.33.0
New module variables collect_inventory_aws_backup_recovery_points added.
Changed the Clumio provider version required to >=0.13.0, <0.15.0.

## 0.32.1
Changed the Clumio provider version required to >=0.12.0, <0.14.0.

## 0.32.0
Update config versions to latest for each asset.

## 0.31.0
Changed the Clumio provider version required to >=0.11.0, <0.13.0.

## 0.30.0
Updated AWS policies CreateVolume to have permission to access snapshots

## 0.29.0
Updated permission for inventory policy document statement for S3.
Added condition for Dynamodb restore policy statement.

## 0.28.0
Added data source specific AWS backup cloudwatch event rules. 
Changed the Clumio provider version required to >=0.10.0, <0.12.0.

## 0.27.0
New cloudwatch_event_rule added for aws backups.
Changes to inventory policy permissions and cloudwatch event rule event pattern changes corresponding to EBS/EC2,S3 and DynamoDB.

## 0.26.2
Updated the condition for S3 backup policy statement.
Updated configuration version for S3 in post_process_aws_connection.

## 0.26.1
Updated the KeyPolicy permissions for the KMS Key associated with the ClumioInventory SNS topic.
Updated configuration version for S3 and DynamoDB in post_process_aws_connection.

## 0.26.0
Tightened the permissions for inventory and s3 backup and restore policies.
Split the main.tf to common.tf and data source specific terraform config files.
Changed the Clumio provider version required to >=0.9.0, <0.11.0

## 0.25.0
Changed the module config files from JSON to HCL2.
Changed the Clumio provider version required to >=0.8.0, <0.10.0

## 0.24.0
Updated inventory policy with addtional S3 permissions.
EC2 Mssql SSM documents updated.
Changed the Clumio provider version required to >=0.7.2, <0.9.0

## 0.23.0
Changes to permissions for RDS Restore Policy.
New module variables wait_for_ingestion and wait_for_data_plane_resources added.

## 0.22.0
Changed the Clumio provider version required to >=0.5.1, <0.7.0

## 0.21.0
Changes to permissions for RDS Restore Policy and DynamoDB Restore Policy.
EC2 Mssql SSM document bug fixes.

## 0.20.0
Changes to permissions for clumio_ec2_mssql_ssm_instance_policy_document policy.
Minor bug fixes.

## 0.19.0
Changes to permissions for RDS restore policy permissions.

## 0.18.0
Changes to permissions in most policies to make it more specific statements and also split the protect policies into policies for backup and restore.

## 0.17.0
Updates to EC2 Mssql permissios.

## 0.16.0
Updates to EC2 Mssql protect policy document permissions.

## 0.15.0
Updates to EC2 protect policy document permissions.

## 0.14.0
Role chaining enabled by default and s3 permissions change.

## 0.13.0
Updates to s3 policy document permissions.

## 0.12.2
Added permissions boundary to the clumio_s3_continuous_backup_event_bridge_role resource.

## 0.12.1
Updated required provider version for clumio to ~>0.5.0 and documentation updates.

## 0.12.0
- Updates to s3 policy document permissions.
- Changes related to role chaining. A new variable access_via_role_chaining is added which if
set to true will enable role chaining. This will be by default set to true in future once role chaining
becomes the default behavior. 

## 0.11.1
Updated required provider version for clumio to work with 0.4.x and 0.5.x versions of provider.

## 0.11.0
Permission changes to DynamoDB protect policy.

## 0.10.0
Updates to EC2 Mssql policy permissions.

## 0.9.0
Updates to s3 discover policy permissions and role name change to include region in the name for EC2 Mssql.

## 0.8.1
Bug fix.

## 0.8.0
- Updates to RDS policy permissions.
- Attached clumio_kms_managed_policy to clumio_iam_role.

## 0.7.0
Updates to DynamoDB protect policy permissions.

## 0.6.0
Updates to S3 protect policy permissions.

## 0.5.0
- Added permissions boundary for clumio roles.
- Added conditional statements to discover policy so that permissions are added only if the corresponding data source is enabled.

## 0.4.0
- Updates to DynamoDB policy permissions.
- Updated Clumio Provider version required to ~>0.4.0

## 0.3.0
Added is_dynamodb_enabled check for clumio_iam_role_policy and permissions_boundary resources.

## 0.2.0
Updates to EBS, RDS and S3 policy permissions.

## 0.1.0
clumio provider required version changed to ~>0.3.0

## 0.0.5
Changes to make RDS related resources independent of EBS.

## 0.0.4
- Consolidated configuration related changes.
- Required version of TF provider changed to 0.2.3.

## 0.0.3
Added the dynamodb check in the properties for post_process_aws_connection.

## 0.0.2
Changes to include DynamoDB related resources.

## 0.0.1
Initial release.
