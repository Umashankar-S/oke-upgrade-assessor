import unittest
import importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("assessor",Path(__file__).resolve().parents[1]/"oke_upgrade_check.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class RolloutTests(unittest.TestCase):
 def setUp(self):
  raw={'items':[{'metadata':{'name':'web','namespace':'n','generation':1},'spec':{'replicas':2,'selector':{'matchLabels':{'app':'web'}},'template':{'metadata':{'labels':{'app':'web'}},'spec':{'containers':[{'name':'web','readinessProbe':{}}]}}},'status':{'readyReplicas':2,'observedGeneration':1}}]}
  self.w=m.rollout_projection('Deployment',raw)
  self.inv={'resources':{'rollout_workloads':self.w,'rollout_pods':[],'pdbs':[{'Name':'web-pdb','Namespace':'n','Allowed':0,'Expected':2,'Healthy':2,'Selector':{'matchLabels':{'app':'web'}}}]},'coverage':[{'Query':q,'Status':'COLLECTED'} for q in ('pods','deployments','statefulsets','poddisruptionbudgets')]}
 def test_zero_budget(self):
  rows=m.workload_rollout_rows(self.inv);self.assertEqual(rows[0]['Result'],'FAIL');self.assertEqual(rows[1]['Result'],'FAIL');self.assertIn('zero allowance',rows[1]['Finding'])
 def test_namespace(self):
  self.inv['resources']['pdbs'][0]['Namespace']='other';self.assertEqual(m.workload_rollout_rows(self.inv)[1]['Matching PDBs'],'None / unknown')
 def test_overlap(self):
  self.inv['resources']['pdbs']*=2;self.assertIn('Overlapping',m.workload_rollout_rows(self.inv)[-1]['Finding'])
 def test_single(self):
  self.w[0]['Desired']=self.w[0]['Ready']=1;self.inv['resources']['pdbs']=[];self.assertIn('Single replica',m.workload_rollout_rows(self.inv)[0]['Finding'])
 def test_selectors(self):
  self.assertTrue(m.selector_matches({},{}));self.assertFalse(m.selector_matches(None,{}))
  self.assertTrue(m.selector_matches({'matchExpressions':[{'key':'a','operator':'NotIn','values':['b']}]},{}))
  self.assertFalse(m.selector_matches({'matchExpressions':[{'key':'a','operator':'In','values':['b']}]},{}))
 def test_unmanaged_pod(self):
  self.inv['resources']['rollout_pods']=m.rollout_projection('Pod',{'items':[{'metadata':{'name':'bare','namespace':'n'},'spec':{'containers':[{'name':'x'}]},'status':{'phase':'Running'}}]})
  self.assertIn('Unmanaged pod',m.workload_rollout_rows(self.inv)[-1]['Finding'])
if __name__=='__main__':unittest.main()
