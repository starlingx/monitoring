#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
"""DPLL reference switch detection and bounded clockClass hold.

Pin data modelled on a GNR-D (zl3073x) system captured with
pynetlink during an SDP0 -> GNSS failover and the GNSS -> SDP0 revert.
"""
import os
import sys
import unittest
from datetime import datetime
from datetime import timedelta
from unittest.mock import MagicMock
from unittest.mock import Mock
from unittest.mock import patch

sys.modules.setdefault('collectd', MagicMock())
sys.modules.setdefault('tsconfig', MagicMock())
sys.modules.setdefault('tsconfig.tsconfig', MagicMock())
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

import ptp  # noqa: E402
PinState = ptp.PinState
PinType = ptp.PinType

CLOCK_ID = 8312453172452799964
CONFIG = {'dpll': {
    'dpll0': {'name': 'zl3073x',
              'pin_priority_map': 'GNSS_REF4P:0, SDP0_REF0N:15'},
    'dpll1': {'name': 'zl3073x',
              'pin_priority_map': 'GNSS_REF4P:12, SDP0_REF0N:0'},
    'holdover_config': {'ho_0': {'ho_duration': 30}},
}}


def _pin(label, state, lock, ptype=PinType.EXT, prio=0):
    p = Mock()
    p.pin_package_label = label
    p.pin_state = state
    p.pin_type = ptype
    p.pin_priority = prio
    p.lock_status = lock
    return p


class TestParseTimeRefLabels(unittest.TestCase):

    def test_two_dpll_pin_priority_maps(self):
        self.assertEqual(ptp._parse_dpll_mgr_time_ref_labels(CONFIG),
                         {'REF4P', 'REF0N'})

    def test_disconnect_priority_only_is_excluded(self):
        cfg = {'dpll': {'dpll0': {'pin_priority_map': 'SDP0_REF0N:15'}}}
        self.assertEqual(ptp._parse_dpll_mgr_time_ref_labels(cfg), set())

    def test_malformed_entries_ignored(self):
        cfg = {'dpll': {'dpll0': {'pin_priority_map': 'junk, X:abc, GNSS_REF4P:3'},
                        'holdover_config': {'ho_0': {}}}}
        self.assertEqual(ptp._parse_dpll_mgr_time_ref_labels(cfg), {'REF4P'})

    def test_missing_dpll_section(self):
        self.assertEqual(ptp._parse_dpll_mgr_time_ref_labels({}), set())


class TestReferenceSwitchInProgress(unittest.TestCase):

    def setUp(self):
        self._saved = (ptp._dpll_mgr_instance_name,
                       ptp._dpll_mgr_time_ref_labels,
                       dict(ptp.interfaces))
        ptp._dpll_mgr_instance_name = 'dpll-mgr1'
        ptp._dpll_mgr_time_ref_labels = frozenset({'REF4P', 'REF0N'})
        iface = Mock()
        iface.get_switch_id.return_value = CLOCK_ID
        ptp.interfaces['eno8703'] = iface

    def tearDown(self):
        (ptp._dpll_mgr_instance_name, ptp._dpll_mgr_time_ref_labels,
         saved_ifaces) = self._saved
        ptp.interfaces.clear()
        ptp.interfaces.update(saved_ifaces)

    def _call(self, pins, cached_state=None):
        with patch.object(ptp.cgu_handler, 'read_input_pins_now',
                          return_value=pins):
            return ptp._dpll_reference_switch_in_progress(
                'eno8703', cached_state)

    HO = ptp.CLOCK_STATE_HOLDOVER
    LK = ptp.CLOCK_STATE_LOCKED_HO_ACQ

    def test_failover_gnss_selectable_standby(self):
        # SDP0 disabled by dpll-mgr, PPS HOLDOVER, GNSS still SELECTABLE.
        pins = [_pin('REF0N', PinState.DISCONNECTED, self.HO),
                _pin('REF4P', PinState.SELECTABLE, self.HO, PinType.GNSS, 12)]
        self.assertTrue(self._call(pins))

    def test_lock_completing_gnss_connected(self):
        # Pin CONNECTED, DPLL still reporting HOLDOVER (pull-in finishing).
        pins = [_pin('REF0N', PinState.DISCONNECTED, self.HO),
                _pin('REF4P', PinState.CONNECTED, self.HO, PinType.GNSS, 12)]
        self.assertTrue(self._call(pins))

    def test_stale_cached_holdover_switch_completed(self):
        # Poll cache said HOLDOVER, DPLL is now locked on GNSS.
        pins = [_pin('REF0N', PinState.DISCONNECTED, self.LK),
                _pin('REF4P', PinState.CONNECTED, self.LK, PinType.GNSS, 12)]
        self.assertTrue(self._call(pins, cached_state=self.HO))

    def test_locked_without_cached_holdover_is_not_held(self):
        pins = [_pin('REF4P', PinState.CONNECTED, self.LK, PinType.GNSS, 12)]
        self.assertFalse(self._call(pins, cached_state=self.LK))

    def test_relayed_decision_passes_no_cached_state(self):
        # Relayed class (cached_state None) on a locked DPLL is never held.
        pins = [_pin('REF0N', PinState.CONNECTED, self.LK)]
        self.assertFalse(self._call(pins, cached_state=None))

    def test_stale_cached_holdover_but_locked_on_synce_only(self):
        pins = [_pin('REF4P', PinState.DISCONNECTED, self.LK, PinType.GNSS),
                _pin('REF1P', PinState.CONNECTED, self.LK, PinType.MUX)]
        self.assertFalse(self._call(pins, cached_state=self.HO))

    def test_revert_sdp0_selectable(self):
        pins = [_pin('REF0N', PinState.SELECTABLE, self.HO),
                _pin('REF4P', PinState.SELECTABLE, self.HO, PinType.GNSS, 12)]
        self.assertTrue(self._call(pins))

    def test_total_loss_no_live_reference(self):
        pins = [_pin('REF0N', PinState.DISCONNECTED, self.HO),
                _pin('REF4P', PinState.DISCONNECTED, self.HO, PinType.GNSS, 12)]
        self.assertFalse(self._call(pins))

    def test_synce_mux_does_not_count(self):
        ptp._dpll_mgr_time_ref_labels = frozenset({'REF4P', 'REF0N', 'REF1P'})
        pins = [_pin('REF0N', PinState.DISCONNECTED, self.HO),
                _pin('REF4P', PinState.DISCONNECTED, self.HO, PinType.GNSS),
                _pin('REF1P', PinState.SELECTABLE, self.HO, PinType.MUX, 10)]
        self.assertFalse(self._call(pins))

    def test_unconfigured_input_does_not_count(self):
        pins = [_pin('REF0N', PinState.DISCONNECTED, self.HO),
                _pin('REF3N', PinState.SELECTABLE, self.HO)]
        self.assertFalse(self._call(pins))

    def test_locked_is_not_a_switch(self):
        pins = [_pin('REF0N', PinState.CONNECTED, self.LK),
                _pin('REF4P', PinState.SELECTABLE, self.LK, PinType.GNSS, 12)]
        self.assertFalse(self._call(pins))

    def test_not_dpll_mgr_host(self):
        ptp._dpll_mgr_instance_name = None
        pins = [_pin('REF4P', PinState.SELECTABLE, self.HO, PinType.GNSS)]
        self.assertFalse(self._call(pins))

    def test_no_pin_map(self):
        ptp._dpll_mgr_time_ref_labels = frozenset()
        pins = [_pin('REF4P', PinState.SELECTABLE, self.HO, PinType.GNSS)]
        self.assertFalse(self._call(pins))

    def test_unknown_interface(self):
        with patch.object(ptp.cgu_handler, 'read_input_pins_now') as sp:
            self.assertFalse(ptp._dpll_reference_switch_in_progress('nope0'))
            sp.assert_not_called()


class TestReferenceSwitchHoldCap(unittest.TestCase):

    def setUp(self):
        self.ctrl = Mock()
        self.ctrl.monitoring_parameters = {}
        self.ctrl.ptp4l_ref_switch_since = None
        self.t0 = datetime(2026, 11, 19, 17, 28, 11)
        self.now = self.t0
        p1 = patch.object(ptp.timeutils, 'utcnow', side_effect=lambda: self.now)
        p2 = patch.object(ptp.timeutils, 'delta_seconds',
                          side_effect=lambda a, b: (b - a).total_seconds())
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

    def _hold(self, switching):
        with patch.object(ptp, '_dpll_reference_switch_in_progress',
                          side_effect=lambda *a, **k: switching):
            return ptp._reference_switch_hold(self.ctrl, 'ptp11', 'eno8703')

    def test_holds_within_cap_then_releases(self):
        self.assertTrue(self._hold(True))
        self.now = self.t0 + timedelta(seconds=29)
        self.assertTrue(self._hold(True))
        self.now = self.t0 + timedelta(seconds=31)
        self.assertFalse(self._hold(True))

    def test_switch_end_resets_timer(self):
        self.assertTrue(self._hold(True))
        self.now = self.t0 + timedelta(seconds=40)
        self.assertFalse(self._hold(False))
        self.assertIsNone(self.ctrl.ptp4l_ref_switch_since)
        self.assertTrue(self._hold(True))

    def test_cap_is_the_code_constant_not_a_monitoring_parameter(self):
        # Not an operator setting: a stray monitoring parameter is ignored.
        self.ctrl.monitoring_parameters = {
            'dpll_ref_switch_hold_max_seconds': '10'}
        self.assertTrue(self._hold(True))
        self.now = self.t0 + timedelta(seconds=11)
        self.assertTrue(self._hold(True))
        with patch.object(ptp, 'DPLL_REF_SWITCH_HOLD_MAX_SECONDS', 10):
            self.assertFalse(self._hold(True))


if __name__ == '__main__':
    unittest.main()
