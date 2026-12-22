variable "secret_arn" {}

resource "aws_ecs_task_definition" "report" {
  container_definitions = jsonencode([{
    name    = "report"
    secrets = [{ name = "DATABASE_PASSWORD", valueFrom = var.secret_arn }]
  }])
}
