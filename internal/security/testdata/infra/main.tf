variable "password" {
  default = "AKIAIOSFODNN7EXAMPLE"
}

resource "aws_secretsmanager_secret" "creds" {
  name        = "AWS_CREDS"
  description = "AKIAIOSFODNN7EXAMPLE"
}

resource "aws_secretsmanager_secret_version" "creds" {
  secret_id     = aws_secretsmanager_secret.creds.id
  secret_string = jsonencode({ password = "AKIAIOSFODNN7EXAMPLE", other = var.password })
}

resource "aws_iam_role_policy" "reader" {
  role = aws_iam_role.reader.id
  policy = jsonencode({
    Statement = [{ Sid = "AKIAIOSFODNN7EXAMPLE", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret_version.creds.arn }]
  })
}

resource "aws_ecs_task_definition" "app" {
  container_definitions = <<JSON
[{
  "name": "app",
  "environment": [{"name": "KEY", "value": "AKIAIOSFODNN7EXAMPLE"}],
  "secrets": [{"name": "PASSWORD", "valueFrom": "${aws_secretsmanager_secret.creds.arn}"}]
}]
JSON
}

module "job" {
  source     = "./job"
  secret_arn = aws_secretsmanager_secret.creds.arn
  password   = "AKIAIOSFODNN7EXAMPLE"
}

resource "aws_db_instance" "own" {
  password = "AKIAIOSFODNN7EXAMPLE"
}

resource "aws_db_instance" "managed" {
  username                    = "AKIAIOSFODNN7EXAMPLE"
  manage_master_user_password = true
}

resource "aws_iam_role_policy" "every" {
  role = aws_iam_role.every.id
  policy = jsonencode({
    Statement = [{ Sid = "AKIAIOSFODNN7EXAMPLE", Effect = "Allow", Action = "secretsmanager:*", Resource = "*" }]
  })
}

resource "aws_secretsmanager_secret_policy" "creds" {
  secret_arn = aws_secretsmanager_secret.creds.arn
  policy = jsonencode({
    Statement = [{
      Sid       = "AKIAIOSFODNN7EXAMPLE"
      Effect    = "Allow"
      Principal = { AWS = [aws_iam_user.named.arn, "AKIAIOSFODNN7EXAMPLE"] }
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
    }]
  })
}
