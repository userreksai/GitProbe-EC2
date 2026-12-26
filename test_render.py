import json
import tempfile
import unittest
from pathlib import Path
from render_pilot import render, read_baseline


class HostConfig(unittest.TestCase):
    def test_local_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            api=d/"05.py"
            config=d/"profile"
            api.write_text('account="123456789012"\nname="demo-vpc"\nrole="DemoQuery"\nregion="ap-east-1"\ncidr="198.51.100.0/24"\nraise Exception("do not execute 05")\n')
            config.write_text("[profile query]\ncredential_process = /opt/helper --role-arn arn:aws:iam::123456789012:role/DemoQuery")
            info=read_baseline(api,config)
            render(info,d)
            self.assertIn('ROLE="DemoQuery"',(d/"hk06.py").read_text(encoding="utf8"))
            self.assertIn('198.51.100.0/24',(d/"hk06.sh").read_text(encoding="utf8"))
            self.assertEqual(json.loads((d/"catalog.example.json").read_bytes())["targets"][0]["policy"]["account"],"123456789012")
            self.assertEqual(len(json.loads((d/"06-query-extra.json").read_bytes())["Statement"][0]["Action"]),6)
            config.write_text(config.read_text().replace("DemoQuery","WrongRole"))
            self.assertRaises(ValueError,read_baseline,api,config)

if __name__=="__main__":
    unittest.main()
