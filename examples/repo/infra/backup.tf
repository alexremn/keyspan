module "backup" {
  source     = "./modules/backup"
  secret_arn = aws_secretsmanager_secret.database.arn
}
