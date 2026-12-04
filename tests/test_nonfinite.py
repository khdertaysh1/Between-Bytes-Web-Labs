from unittest import TestCase
from academy import Academy
class NonFinite(TestCase):
 def test_boundaries_and_other_invalid_values(self):
  for value in ('0','25','100','1e1'):
   r=Academy().run('code-nonfinite','fixed',{'amount':value});self.assertEqual(r['status'],200);self.assertTrue(r['data']['finite'])
  for value in ('-1','101','Infinity','-Infinity','garbage'):
   for mode in ('fixed','vulnerable'):
    r=Academy().run('code-nonfinite',mode,{'amount':value});self.assertEqual(r['status'],422);self.assertFalse(r['impact'])
 def test_nan_matching_evidence_and_no_state_mutation(self):
  a=Academy();cid='code-nonfinite'
  self.assertFalse(a.flags)
  self.assertFalse(a.run(cid,'vulnerable',{'amount':'NaN'})['flag'])
  self.assertFalse(a.run(cid,'fixed',{'amount':'nan'})['flag'])
  self.assertFalse(a.run(cid,'fixed',{'amount':'25'})['flag'])
  self.assertTrue(a.run(cid,'fixed',{'amount':'NaN'})['flag'])
  self.assertTrue(all(s=={} for s in a.states.values()))
