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

    def test_vpc_denial_is_reported_without_credentials(self):
        exc=ClientError({"Error":{"Code":"UnauthorizedOperation",
            "Message":"private-data with an explicit deny in a service control policy"}},"DescribeVpcs")
        self.ec2.describe_vpcs.side_effect=exc
        with patch.object(hk06,"connect",return_value=self.ec2):
            with self.assertRaises(ClientError) as failure:
                hk06.diagnose()
        hk06.report_aws_error(failure.exception)
        text=self.logs.getvalue()
        self.assertIn("OK sts:GetCallerIdentity",text)
        self.assertIn("FAIL ec2:DescribeVpcs UnauthorizedOperation",text)
        self.assertIn("SCP",text)
        self.assertIn("explicit deny",text)
        self.assertNotIn("private-data",text)
        self.ec2.describe_images.assert_not_called()

    def test_identity_mismatch_stops_before_ec2(self):
        with patch.object(hk06.boto3,"Session") as session:
            client=session.return_value.client
            client.return_value.get_caller_identity.return_value={"Account":"000000000000","Arn":"other"}
            self.assertRaises(Denied,hk06.diagnose)
            self.assertEqual([c.args[0] for c in client.call_args_list],["sts"])

    def test_vpc_diagnosis_is_read_only(self):
        with patch.object(hk06,"connect",return_value=self.ec2):
            hk06.diagnose()
        self.assertIn("OK ec2:DescribeVpcs",self.logs.getvalue())
        self.assertEqual([c[0] for c in self.ec2.method_calls],["describe_vpcs"])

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

    def test_discovery_without_catalog(self):
        ec=self.ec2
        ec.can_paginate.side_effect=lambda op:op=="describe_instance_type_offerings"
        ec.describe_key_pairs.return_value={"KeyPairs":[dict(KeyName="demo-key.pem",KeyType="ed25519",KeyFingerprint="fp")]}
        ec.describe_vpcs.return_value["Vpcs"].extend([
            dict(VpcId="vpc-second",IsDefault=False,OwnerId=hk06.ACCOUNT,State="available",CidrBlock="198.51.100.0/24"),
            dict(VpcId="vpc-other",OwnerId="000000000000",State="available")])
        ec.describe_subnets.return_value["Subnets"][0]["VpcId"]="vpc-second"
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp)
            (d/"api.key").write_text("b"*64)
            with patch.object(hk06,"HERE",d),patch.object(hk06,"connect",return_value=ec),patch.dict(os.environ,CREDENTIALS_DIRECTORY=temp,GP_OPTIONS_SCOPE="account-readonly"):
                with TestClient(hk06.app) as client:
                    url="/api/v1/ec2/options"
                    headers={"X-API-Key":"b"*64}
                    self.assertEqual(client.get(url).status_code,401)
                    r=client.get(url,headers=headers)
                    self.assertEqual(r.status_code,200)
                    o=r.json()["options"]
                    self.assertEqual([n["id"] for n in o["networks"]],[V,"vpc-second"])
                    self.assertEqual(o["networks"][0]["subnets"],[])
                    self.assertEqual(o["networks"][0]["groups"][0]["id"],G)
                    self.assertEqual(o["networks"][1]["subnets"][0]["id"],S)
                    self.assertEqual(o["networks"][1]["groups"],[])
                    self.assertEqual(o["keys"][0]["id"],"demo-key.pem")
                    self.assertEqual(o["images"][0]["id"],I)
                    self.assertEqual(o["types"][0]["id"],"t3.micro")
                    ec.describe_key_pairs.return_value={"KeyPairs":[]}
                    ec.describe_subnets.return_value={"Subnets":[]}
                    r=client.get(url,headers=headers)
                    self.assertEqual(r.status_code,200)
                    self.assertEqual(r.json()["options"]["keys"],[])
                    self.assertEqual(client.post(url,headers=headers).status_code,405)

if __name__=="__main__":
    unittest.main(verbosity=2)
