variable "aws_region" {
  description = "AWS Region for deployment"
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Project name"
  type        = string
  default     = "aws-sg-compliance-checker"
}

variable "bucket_name" {
  description = "S3 bucket for compliance reports"
  type        = string
}

variable "notification_email" {
  description = "Email to receive compliance reports"
  type        = string
}

variable "lambda_function_name" {
  description = "Lambda Function Name"
  type        = string
  default     = "security-group-compliance-checker"
}