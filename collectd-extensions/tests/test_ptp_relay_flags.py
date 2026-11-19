#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Unit tests for what check_clock_class() writes to the fronthaul while it
relays the backhaul GM, and for the backhaul TIME_PROPERTIES read.

The oracle is the dict handed to write_ptp4l_gm_fields (the real emit), and
the dict returned by _backhaul_forwardable_clock_class (the real relay).
"""

import contextlib
import os
import sys
import unittest

from types import SimpleNamespace
from unittest.mock import MagicMock
from unittest.mock import Mock
from unittest.mock import patch

sys.modules.setdefault('collectd', MagicMock())
sys.modules.setdefault('tsconfig', MagicMock())
sys.modules.setdefault('tsconfig.tsconfig', MagicMock())
sys.modules.setdefault('plugin_common', MagicMock())
sys.modules.setdefault('fm_api', MagicMock())
sys.modules.setdefault('fm_api.constants', MagicMock())
sys.modules.setdefault('fm_api.fm_api', MagicMock())
sys.modules.setdefault('ptp_interface', MagicMock())
sys.modules.setdefault('ptp_gnss_monitor', MagicMock())
sys.modules.setdefault('cgu_handler', MagicMock())
sys.modules.setdefault('pynetlink', MagicMock())
sys.modules.setdefault('oslo_utils', MagicMock())
sys.modules.setdefault('oslo_utils.timeutils', MagicMock())

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

import ptp  # noqa: E402

INSTANCE = 'ptp11'
PORT = 'eno8703'
HO_IFACE = PORT


def _fwd(clock_class='6', **extra):
    forwarded = {'clockClass': clock_class, 'clockAccuracy': '0x20',
                 'offsetScaledLogVariance': '0x4e5d',
                 'timeSource': '0x20', 'currentUtcOffsetValid': 1,
                 'frequencyTraceable': 1}
    forwarded.update(extra)
    return forwarded


class CheckClockClassHarness(unittest.TestCase):
    """Run check_clock_class() on a dpll-mgr GNR-D leader, relaying."""

    def setUp(self):
        self.locked = ptp.CLOCK_STATE_LOCKED
        self.ctrl = SimpleNamespace(
            interface=PORT,
            instance_type=ptp.PTP_INSTANCE_TYPE_PTP4L,
            monitoring_parameters={'holdover_seconds': 14400},
            holdover_timestamp={},
            ptp4l_prc_state=None,
            ptp4l_relayed_flags=None,
            ptp4l_freerun_parent_polls=0,
            ptp4l_relayed_triple=None,
            ptp4l_reselect_hold=False,
            ptp4l_ref_switch_since=None,
            ptp4l_parent_pre_loss_class=None,
        )
        iface = Mock()
        iface.get_family.return_value = 'Granite Rapid-D'
        self._saved = (ptp.ptpinstances, ptp.interfaces,
                       ptp.ts2phc_instance_map)
        ptp.ptpinstances = {INSTANCE: self.ctrl}
        ptp.interfaces = {PORT: iface}
        ptp.ts2phc_instance_map = {PORT: 'ts1'}
        self.gm_class = '6'
        self.state = self.locked
        self.local_gnss_locked = False
        self.forwarded = None
        self.backhaul_holdover = None
        self.ts2 = SimpleNamespace(
            instance_type=ptp.PTP_INSTANCE_TYPE_TS2PHC,
            holdover_timestamp={HO_IFACE: object()},
            monitoring_parameters={'holdover_seconds': 14400})
        ptp.ptpinstances['ts1'] = self.ts2

    def tearDown(self):
        (ptp.ptpinstances, ptp.interfaces,
         ptp.ts2phc_instance_map) = self._saved

    def extra_patches(self):
        """Context manager for the patches a subclass needs (default none)."""
        return contextlib.nullcontext()

    def poll(self):
        """One check_clock_class() poll; return the list of emitted dicts."""
        emitted = []

        def _emit(instance, fields):
            emitted.append(dict(fields))

        with self.extra_patches(), patch('ptp.write_ptp4l_gm_fields', side_effect=_emit), \
             patch('ptp.is_service_running', return_value=True), \
             patch('ptp.get_base_port', return_value=PORT), \
             patch('ptp.get_dpll_state', return_value=(self.state, None)), \
             patch('ptp._is_synce_only_frequency_holdover',
                   return_value=False), \
             patch('ptp._local_gnss_locked',
                   return_value=self.local_gnss_locked), \
             patch('ptp._cc6_passthrough_class',
                   return_value=self.forwarded), \
             patch('ptp._backhaul_holdover_clock_class',
                   return_value=self.backhaul_holdover), \
             patch('ptp.workaround_for_stale_parent_data_set'), \
             patch('ptp.timeutils') as time_mock, \
             patch('ptp.query_pmc',
                   return_value={'clockClass': self.gm_class}):
            time_mock.delta_seconds.return_value = 60
            ptp.check_clock_class(INSTANCE)
        return emitted


class TestRelayedFlagsReachTheWrite(CheckClockClassHarness):
    """The relayed flags are what is written, and a flag change is written."""

    def test_flags_and_utc_valid_reach_write(self):
        self.gm_class = '248'
        self.forwarded = _fwd('140', timeSource='0xa0',
                              currentUtcOffsetValid=0,
                              frequencyTraceable=0, timeTraceable=0)
        emitted = self.poll()
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]['clockClass'], '140')
        self.assertEqual(emitted[0]['currentUtcOffsetValid'], 0)
        self.assertEqual(emitted[0]['frequencyTraceable'], 0)
        self.assertEqual(emitted[0]['timeTraceable'], 0)

    def test_flag_change_at_same_class_is_written(self):
        # First poll writes (class changes 248 -> 6), second is steady, third
        # has the GM dropping frequencyTraceable at an UNCHANGED class.
        self.gm_class = '248'
        self.forwarded = _fwd('6')
        self.assertEqual(len(self.poll()), 1)
        self.gm_class = '6'
        self.assertEqual(self.poll(), [])
        self.forwarded = _fwd('6', frequencyTraceable=0)
        emitted = self.poll()
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]['clockClass'], '6')
        self.assertEqual(emitted[0]['frequencyTraceable'], 0)
        self.assertEqual(self.poll(), [])

    def test_utc_offset_valid_change_at_same_class_is_written(self):
        self.gm_class = '6'
        self.forwarded = _fwd('6')
        self.poll()
        self.forwarded = _fwd('6', currentUtcOffsetValid=0)
        emitted = self.poll()
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]['currentUtcOffsetValid'], 0)

    def test_time_traceable_mirrors_parent(self):
        # cc6 is timeTraceable in Table 2; a parent that says otherwise wins.
        self.gm_class = '248'
        self.forwarded = _fwd('6', timeTraceable=0)
        emitted = self.poll()
        self.assertEqual(emitted[0]['timeTraceable'], 0)

    def test_time_traceable_falls_back_to_table_2(self):
        self.gm_class = '248'
        self.forwarded = _fwd('140', frequencyTraceable=1)
        emitted = self.poll()
        self.assertEqual(emitted[0]['timeTraceable'], 0)  # Table 2: 140 FALSE

    def test_no_relay_forgets_the_flags(self):
        self.gm_class = '6'
        self.forwarded = _fwd('6')
        self.poll()
        self.assertIsNotNone(self.ctrl.ptp4l_relayed_flags)
        self.forwarded = None
        self.poll()
        self.assertIsNone(self.ctrl.ptp4l_relayed_flags)

    def test_unchanged_relay_writes_nothing(self):
        self.gm_class = '6'
        self.forwarded = _fwd('6')
        self.poll()
        self.assertEqual(self.poll(), [])
        self.assertEqual(self.poll(), [])


class TestFreerunParentRelay(CheckClockClassHarness):
    """A 248 parent is relayed after FREERUN_RELAY_CONFIRM_POLLS polls."""

    def freerun(self, **extra):
        fields = dict(clockAccuracy='0xfe', offsetScaledLogVariance='0xffff',
                      timeSource='0xa0', currentUtcOffsetValid=0,
                      frequencyTraceable=0, timeTraceable=0)
        fields.update(extra)
        return _fwd('248', **fields)

    def test_first_poll_holds_the_advertised_class(self):
        self.gm_class = '6'
        self.forwarded = self.freerun()
        self.assertEqual(self.poll(), [])
        self.assertEqual(self.ctrl.ptp4l_freerun_parent_polls, 1)
        self.assertIsNone(self.ctrl.ptp4l_relayed_triple)

    def test_second_consecutive_poll_relays_248(self):
        self.gm_class = '6'
        self.forwarded = self.freerun()
        self.poll()
        emitted = self.poll()
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]['clockClass'], '248')
        self.assertEqual(emitted[0]['timeTraceable'], 0)
        self.assertEqual(emitted[0]['frequencyTraceable'], 0)
        self.assertEqual(emitted[0]['currentUtcOffsetValid'], 0)
        self.assertEqual(emitted[0]['clockAccuracy'], '0xfe')
        self.assertEqual(emitted[0]['offsetScaledLogVariance'], '0xffff')
        self.assertEqual(self.ctrl.ptp4l_relayed_triple['clockClass'], '248')

    def test_one_poll_blip_never_reaches_the_write(self):
        self.gm_class = '6'
        self.forwarded = _fwd('6')
        self.poll()                         # steady relay of cc6
        self.forwarded = self.freerun()
        self.assertEqual(self.poll(), [])
        self.forwarded = _fwd('6')          # the GM is back
        self.assertEqual(self.poll(), [])   # still cc6, nothing to write
        self.assertEqual(self.ctrl.ptp4l_freerun_parent_polls, 0)
        self.forwarded = self.freerun()     # a later blip starts from zero
        self.assertEqual(self.poll(), [])

    def test_recovery_writes_the_locked_class_and_resets(self):
        self.gm_class = '6'
        self.forwarded = self.freerun()
        self.poll()
        self.poll()
        self.gm_class = '248'
        self.forwarded = _fwd('6')
        emitted = self.poll()
        self.assertEqual(emitted[0]['clockClass'], '6')
        self.assertEqual(emitted[0]['timeTraceable'], 1)
        self.assertEqual(self.ctrl.ptp4l_freerun_parent_polls, 0)

    def test_degraded_relay_is_held_not_dropped_to_the_local_class(self):
        # Advertising 7 (relayed); the parent goes 248. The local ladder would
        # say 6 -- that glitch must not be written, 7 is held for one poll.
        self.gm_class = '7'
        self.forwarded = self.freerun()
        self.assertEqual(self.poll(), [])
        emitted = self.poll()
        self.assertEqual(emitted[0]['clockClass'], '248')

    def test_each_leader_counts_its_own_polls(self):
        other = SimpleNamespace(**vars(self.ctrl))
        self.forwarded = self.freerun()
        self.gm_class = '6'
        self.poll()
        self.assertEqual(self.ctrl.ptp4l_freerun_parent_polls, 1)
        self.assertEqual(other.ptp4l_freerun_parent_polls, 0)


class TestBackhaulTimePropertiesRead(unittest.TestCase):
    """_backhaul_forwardable_clock_class(): TIME_PROPERTIES handling."""

    PARENT = {'gm.ClockClass': '6', 'gm.ClockAccuracy': '0x20',
              'gm.OffsetScaledLogVariance': '0x4e5d'}
    GOOD = {'timeSource': '0x20', 'currentUtcOffsetValid': 1,
            'timeTraceable': 1, 'frequencyTraceable': 1}

    def setUp(self):
        self._saved = ptp._dpll_mgr_backhaul_instance
        ptp._dpll_mgr_backhaul_instance = 'ptp01bh'
        ptp._bh_time_properties_cache.clear()
        self.parent = dict(self.PARENT)
        self.tp = dict(self.GOOD)

    def tearDown(self):
        ptp._dpll_mgr_backhaul_instance = self._saved
        ptp._bh_time_properties_cache.clear()

    def relay(self):
        def _pmc(instance, dataset, query_action='GET'):
            if dataset == 'TIME_PROPERTIES_DATA_SET':
                return self.tp
            return self.parent
        with patch('ptp.query_pmc', side_effect=_pmc), \
             patch('ptp.query_pmc_indexed',
                   return_value={'0': {'portState': 'SLAVE'}}):
            return ptp._backhaul_forwardable_clock_class()

    def test_all_time_properties_are_relayed(self):
        self.tp = {'timeSource': '0xa0', 'currentUtcOffsetValid': 0,
                   'timeTraceable': 0, 'frequencyTraceable': 0}
        result = self.relay()
        self.assertEqual(result['timeSource'], '0xa0')
        self.assertEqual(result['currentUtcOffsetValid'], 0)
        self.assertEqual(result['timeTraceable'], 0)
        self.assertEqual(result['frequencyTraceable'], 0)

    def test_failed_query_reuses_last_good_values(self):
        self.assertEqual(self.relay()['timeSource'], '0x20')
        self.tp = {}                       # pmc failed this poll
        result = self.relay()
        self.assertEqual(result['timeSource'], '0x20')
        self.assertEqual(result['currentUtcOffsetValid'], 1)
        self.assertEqual(result['frequencyTraceable'], 1)

    def test_failed_first_query_relays_no_defaults(self):
        self.tp = {}
        result = self.relay()
        self.assertEqual(result['clockClass'], '6')
        self.assertNotIn('timeSource', result)
        self.assertNotIn('currentUtcOffsetValid', result)

    def test_lost_backhaul_drops_the_cached_values(self):
        self.relay()
        self.parent = {'gm.ClockClass': '255'}      # not forwardable
        self.assertIsNone(self.relay())
        self.parent = dict(self.PARENT)
        self.tp = {}                       # failed read after the re-lock
        result = self.relay()
        self.assertNotIn('timeSource', result)

    def test_new_good_query_replaces_the_cache(self):
        self.relay()
        self.tp = dict(self.GOOD, timeSource='0xa0')
        self.relay()
        self.tp = {}
        self.assertEqual(self.relay()['timeSource'], '0xa0')


if __name__ == '__main__':
    unittest.main()
