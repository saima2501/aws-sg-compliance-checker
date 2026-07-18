# ---------------------------------------------
# Get the default VPC
# ---------------------------------------------
data "aws_vpc" "default" {
  default = true
}

# ---------------------------------------------
# Security Group 1 - Compliant
# ---------------------------------------------
resource "aws_security_group" "compliant_sg" {
  name        = "SG-Compliant"
  description = "Compliant security group for monitoring project"
  vpc_id      = data.aws_vpc.default.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "SG-Compliant"
  }
}

# ---------------------------------------------
# Security Group 2 - Bad SSH
# ---------------------------------------------
resource "aws_security_group" "bad_ssh_sg" {
  name        = "SG-Bad-SSH"
  description = "Security group with SSH open to the Internet"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "SSH open to world"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "SG-Bad-SSH"
  }
}

# ---------------------------------------------
# Security Group 3 - Bad RDP
# ---------------------------------------------
resource "aws_security_group" "bad_rdp_sg" {
  name        = "SG-Bad-RDP"
  description = "Security group with RDP open to the Internet"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "RDP open to world"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "SG-Bad-RDP"
  }
}