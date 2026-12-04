terraform {
  required_version = ">= 1.5"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
}
provider "aws" { region = var.region }
variable "region" { default = "us-east-1" }
variable "reserved_concurrency" {
  description = "Reserved concurrency for the function. Use -1 for none (new accounts have a low account limit and reject reservations)."
  default     = -1
}
variable "api_token" {
  description = "Shared secret expected in the X-Api-Token header"
  sensitive   = true
}

data "archive_file" "zip" {
  type        = "zip"
  source_dir  = "${path.module}/../lambda"
  output_path = "${path.module}/phishguard.zip"
}
resource "aws_iam_role" "fn" {
  name = "phishguard-lambda"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
  Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role_policy_attachment" "logs" {
  role       = aws_iam_role.fn.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
resource "aws_lambda_function" "fn" {
  function_name                  = "phishguard-api"
  role                           = aws_iam_role.fn.arn
  runtime                        = "python3.12"
  handler                        = "phishguard.handler"
  filename                       = data.archive_file.zip.output_path
  source_code_hash               = data.archive_file.zip.output_base64sha256
  timeout                        = 5
  memory_size                    = 128
  reserved_concurrent_executions = var.reserved_concurrency
  environment {
    variables = { API_TOKEN = var.api_token }
  }
}
resource "aws_apigatewayv2_api" "api" {
  name          = "phishguard"
  protocol_type = "HTTP"
  cors_configuration {
    allow_origins = ["*"]
    allow_methods = ["POST", "OPTIONS"]
    allow_headers = ["content-type", "x-api-token"]
  }
}
resource "aws_apigatewayv2_integration" "fn" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.fn.invoke_arn
  payload_format_version = "2.0"
}
resource "aws_apigatewayv2_route" "scan" {
  api_id    = aws_apigatewayv2_api.api.id
  route_key = "POST /scan"
  target    = "integrations/${aws_apigatewayv2_integration.fn.id}"
}
resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.api.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = 10
    throttling_rate_limit  = 5
  }
}
resource "aws_lambda_permission" "apigw" {
  statement_id  = "apigw"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}/*/*"
}
output "scan_url" { value = "${aws_apigatewayv2_api.api.api_endpoint}/scan" }
