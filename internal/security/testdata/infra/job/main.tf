variable "secret_arn" {}
variable "password" {}

resource "aws_iam_user_policy" "job" {
  user = aws_iam_user.job.name
  policy = jsonencode({
    Statement = [{ Sid = var.password, Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = [var.secret_arn, "AKIAIOSFODNN7EXAMPLE"] }]
  })
}
