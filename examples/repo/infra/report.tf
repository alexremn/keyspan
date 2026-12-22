module "report" {
  source     = "./modules/report"
  secret_arn = aws_secretsmanager_secret.database.arn
}
