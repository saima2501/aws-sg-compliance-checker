output "s3_bucket_name" {
  description = "S3 bucket storing compliance reports"
  value       = aws_s3_bucket.compliance_reports.bucket
}

output "sns_topic_arn" {
  description = "SNS Topic ARN"
  value       = aws_sns_topic.compliance_notifications.arn
}

output "lambda_function_name" {
  description = "Lambda Function Name"
  value       = aws_lambda_function.compliance_checker.function_name
}

output "eventbridge_rule_name" {
  description = "EventBridge Rule"
  value       = aws_cloudwatch_event_rule.hourly_schedule.name
}

output "security_groups" {
  description = "Created Security Groups"

  value = [
    aws_security_group.compliant_sg.name,
    aws_security_group.bad_ssh_sg.name,
    aws_security_group.bad_rdp_sg.name
  ]
}