import time
import unittest
import check_certspotter as plugin

class RuntimeTests(unittest.TestCase):
    def test_timeout_preserves_completed_page(self):
        domain = 'example.org'
        state = {'domains': {domain: {'cursor': 'old', 'initialized': True}}}
        def fetch(domain, cursor, token, timeout):
            if cursor == 'old':
                return [{'id': 'new'}]
            time.sleep(2)
        findings, errors, queries = plugin.poll([domain], state, 'dummy', 0.1, 2, fetch)
        self.assertEqual(queries, 2)
        self.assertEqual(state['domains'][domain]['cursor'], 'new')
        self.assertEqual(findings, [(domain, {'id': 'new'})])
        self.assertTrue(any('deadline exceeded' in error for error in errors))
