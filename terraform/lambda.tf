# ---------------------------------------------
# Package Lambda Function
# ---------------------------------------------
data "archive_file" "lambda_zip" {
  type = "zip"

  source_file = "${path.module}/../src/lambda_function.py"

  output_path = "${path.module}/lambda_function.zip"
}

# ---------------------------------------------
# Lambda Function
# ---------------------------------------------
resource "aws_lambda_function" "compliance_checker" {

  function_name = var.lambda_function_name

  role = aws_iam_role.lambda_role.arn

  handler = "lambda_function.lambda_handler"

  runtime = "python3.12"

  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256

  timeout     = 60
  memory_size = 256

  environment {
  variables = {
    REPORT_BUCKET_NAME = aws_s3_bucket.compliance_reports.bucket
    SNS_TOPIC_ARN      = aws_sns_topic.compliance_notifications.arn
    SCAN_REGIONS       = var.aws_region
    STRICT_MODE        = "false"
  }
}

  tags = {

    Project = var.project_name

  }

}