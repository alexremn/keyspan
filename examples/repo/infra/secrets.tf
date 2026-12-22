resource "aws_secretsmanager_secret" "database" {
  name = "${var.environment}/database/password"
}

variable "environment" {
  default = "prod"
}
