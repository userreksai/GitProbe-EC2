import json,os,tempfile,unittest,contextlib,io
from pathlib import Path
from unittest.mock import Mock,patch
from fastapi.testclient import TestClient
from botocore.exceptions import ClientError
import hk06
from policy import Denied

V="vpc-12345678901234567"
S="subnet-12345678901234567"
G="sg-12345678901234567"
I="ami-12345678901234567"
def sample():
    m=Mock()
    m.describe_vpcs.return_value={"Vpcs":[dict(VpcId=V,OwnerId=hk06.ACCOUNT,Tags=[dict(Key="Name",Value=hk06.NAME)],CidrBlock=hk06.CIDR,State="available",IsDefault=False)]}
    m.describe_subnets.return_value={"Subnets":[dict(SubnetId=S,VpcId=V,OwnerId=hk06.ACCOUNT,AvailabilityZone="ap-east-1a",CidrBlock="192.0.2.0/27",MapPublicIpOnLaunch=False,AvailableIpAddressCount=16,State="available")]}
    m.describe_security_groups.return_value={"SecurityGroups":[dict(GroupId=G,VpcId=V,OwnerId=hk06.ACCOUNT,GroupName="test",IpPermissions=[])]}
    m.describe_images.return_value={"Images":[dict(ImageId=I,Name="ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-20260305",OwnerId=hk06.CANONICAL,Architecture="x86_64",RootDeviceName="/dev/sda1",RootDeviceType="ebs",VirtualizationType="hvm",CreationDate="2026",State="available",BlockDeviceMappings=[dict(DeviceName="/dev/sda1",Ebs=dict(VolumeSize=8))])]}
    m.describe_instance_types.return_value={"InstanceTypes":[dict(InstanceType="t3.micro",ProcessorInfo=dict(SupportedArchitectures=["x86_64"]),VCpuInfo=dict(DefaultVCpus=2),MemoryInfo=dict(SizeInMiB=1024),SupportedRootDeviceTypes=["ebs"])]}
    m.get_paginator.return_value.paginate.return_value=[{"InstanceTypeOfferings":[dict(InstanceType="t3.micro",Location="ap-east-1a")]}]
    m.describe_key_pairs.return_value={"KeyPairs":[dict(KeyName="ops",KeyFingerprint="demo")]}
    return m

class Pilot(unittest.TestCase):
    def setUp(self):
        self.ec2=sample()
        self.logs=io.StringIO()
        self.enterContext(contextlib.redirect_stderr(self.logs))

    def catalog(self):
        s=io.StringIO()
        with patch("builtins.input",side_effect=[I,"ops",S,G,"ops.hk"]),contextlib.redirect_stdout(s):
            hk06.prepare(self.ec2)
        return json.loads(s.getvalue())

    def test_old_iam_reports_six(self):
        for name in ("describe_subnets","describe_security_groups","describe_images","describe_instance_types","describe_key_pairs"):
            getattr(self.ec2,name).side_effect=ClientError({"Error":{"Code":"UnauthorizedOperation"}},name)
        self.ec2.get_paginator.return_value.paginate.side_effect=ClientError({"Error":{"Code":"UnauthorizedOperation"}},"DescribeInstanceTypeOfferings")
        self.assertRaises(Denied,hk06.discover,self.ec2)
        self.assertEqual(self.logs.getvalue().count("FAIL ec2:"),6)

    def test_wrong_vpc(self):
        c=self.catalog()
        self.ec2.describe_vpcs.return_value["Vpcs"][0]["VpcId"]="vpc-wrong"
        self.assertRaises(Denied,hk06.resolve,self.ec2,c)

    def test_ssh_open(self):
        self.ec2.describe_security_groups.return_value["SecurityGroups"][0]["IpPermissions"]=[dict(IpRanges=[dict(CidrIp="0.0.0.0/0")])]
        self.assertRaises(Denied,self.catalog)

    def test_api_and_directory(self):
        hk06.discover(self.ec2)
        c=self.catalog()
        self.assertEqual(len(c["targets"]),7)
        self.assertFalse(any(t["enabled"] for t in c["targets"]))
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp)
            (d/"api.key").write_text("a"*64)
            (d/"catalog.json").write_text(json.dumps(c))
            with patch.object(hk06,"HERE",d),patch.object(hk06,"connect",return_value=self.ec2),patch.dict(os.environ,CREDENTIALS_DIRECTORY=temp):
                client=TestClient(hk06.app)
                url="/api/v1/ec2/options"
                headers={"X-API-Key":"a"*64}
                self.assertEqual(client.get(url).status_code,401)
                self.assertEqual(client.get(url+"?role=admin",headers=headers).status_code,400)
                r=client.get(url,headers=headers)
                self.assertEqual(r.status_code,200)
                self.assertEqual(r.json()["options"]["networks"][0]["subnets"][0]["id"],S)
                self.assertNotIn("ops.hk",r.text)
                self.assertEqual(client.post(url,headers=headers).status_code,405)
                client.close()

if __name__=="__main__":
    unittest.main(verbosity=2)
