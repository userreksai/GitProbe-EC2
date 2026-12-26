mock_provider "aws" {}

run "one_encrypted_private_ec2" {
  command = plan
  variables {
    ticket = {
      account = "123456789012"
      region  = "ap-east-1"
      target  = "demo"
      id      = "0123456789abcdef0123456789abcdef"
      name    = "example-test"
      image   = "ami-123456789abcdef01"
      type    = "t3.micro"
      subnet  = "subnet-123456789abcdef01"
      groups  = ["sg-123456789abcdef01"]
      key     = "test"
      disk    = 20
    }
  }
  assert {
    condition     = aws_instance.requested.associate_public_ip_address == false && aws_instance.requested.metadata_options[0].http_tokens == "required"
    error_message = "Only private instances with IMDSv2 are allowed"
  }
  assert {
    condition     = aws_instance.requested.root_block_device[0].encrypted && aws_instance.requested.root_block_device[0].volume_type == "gp3"
    error_message = "Only encrypted gp3 disks are allowed"
  }
}
