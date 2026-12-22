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
