# ---------------------------------------------
# EventBridge Rule
# ---------------------------------------------
resource "aws_cloudwatch_event_rule" "hourly_schedule" {
  name                = "${var.project_name}-hourly-schedule"
  description         = "Runs the Security Group Compliance Checker every hour"
  schedule_expression = "rate(1 hour)"

  tags = {
    Project = var.project_name
  }
}

# ---------------------------------------------
# EventBridge Target
# ---------------------------------------------
resource "aws_cloudwatch_event_target" "lambda_target" {
  rule      = aws_cloudwatch_event_rule.hourly_schedule.name
  target_id = "SecurityGroupComplianceChecker"
  arn       = aws_lambda_function.compliance_checker.arn
}

# ---------------------------------------------
# Allow EventBridge to invoke Lambda
# ---------------------------------------------
resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.compliance_checker.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.hourly_schedule.arn
}