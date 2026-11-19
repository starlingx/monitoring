#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Unit tests for the DPLL reference-switch hold and the parent-class latch as
wired into check_clock_class().

The oracle is the dict handed to write_ptp4l_gm_fields and the ctrl state
check_clock_class() leaves behind.
"""

import contextlib
import unittest

from unittest.mock import patch

import ptp
from tests.test_ptp_relay_flags import _fwd
from tests.test_ptp_relay_flags import CheckClockClassHarness
from tests.test_ptp_relay_flags import HO_IFACE


class RefSwitchHarness(CheckClockClassHarness):
    """check_clock_class() harness with _reference_switch_hold patched."""

    def setUp(self):
        super().setUp()
        self.hold = False

    def extra_patches(self):
        stack = contextlib.ExitStack()
        self.hold_mock = stack.enter_context(
            patch('ptp._reference_switch_hold', return_value=self.hold))
        return stack


class TestReferenceSwitchHoldWiring(RefSwitchHarness):
    """check_clock_class() -> _reference_switch_hold()."""

    def test_relayed_class_change_is_never_held(self):
        self.gm_class = '6'
        self.forwarded = _fwd('7')
        self.hold = True  # a switch window is open
        emitted = self.poll()
        self.hold_mock.assert_not_called()
        self.assertEqual(emitted[0]['clockClass'], '7')
        self.assertFalse(self.ctrl.ptp4l_reselect_hold)

    def test_local_degraded_class_is_held_in_a_switch_window(self):
        self.gm_class = '6'
        self.state = ptp.CLOCK_STATE_HOLDOVER
        self.hold = True
        emitted = self.poll()
        self.hold_mock.assert_called_once()
        self.assertEqual(self.hold_mock.call_args.kwargs['cached_state'],
                         ptp.CLOCK_STATE_HOLDOVER)
        self.assertEqual(emitted, [])           # advertised class kept
        self.assertTrue(self.ctrl.ptp4l_reselect_hold)

    def test_local_degraded_class_is_written_when_not_in_a_switch(self):
        self.gm_class = '6'
        self.state = ptp.CLOCK_STATE_HOLDOVER
        self.hold = False
        emitted = self.poll()
        self.assertEqual(emitted[0]['clockClass'], '7')
        self.assertFalse(self.ctrl.ptp4l_reselect_hold)

    def test_unchanged_class_ends_the_switch_episode(self):
        self.gm_class = '6'
        self.ctrl.ptp4l_ref_switch_since = object()
        self.poll()     # locked, class 6 == current 6
        self.hold_mock.assert_not_called()
        self.assertIsNone(self.ctrl.ptp4l_ref_switch_since)


class TestHoldoverLatchWiring(RefSwitchHarness):
    """Latch the parent class while relaying; clear it on a GNSS relock."""

    def test_latch_is_set_while_relaying(self):
        self.gm_class = '6'
        self.forwarded = _fwd('7')
        self.poll()
        self.assertEqual(self.ctrl.ptp4l_parent_pre_loss_class, '7')

    def test_relay_clears_the_holdover_timestamp(self):
        self.ctrl.holdover_timestamp[HO_IFACE] = object()
        self.forwarded = _fwd('6')
        self.poll()
        self.assertIsNone(self.ctrl.holdover_timestamp[HO_IFACE])

    def test_gnss_relock_clears_latch_and_timestamp(self):
        self.ctrl.holdover_timestamp[HO_IFACE] = object()
        self.ctrl.ptp4l_parent_pre_loss_class = '165'
        self.local_gnss_locked = True
        self.forwarded = None
        self.poll()
        self.assertIsNone(self.ctrl.holdover_timestamp[HO_IFACE])
        self.assertIsNone(self.ctrl.ptp4l_parent_pre_loss_class)

    def test_no_relock_keeps_latch_and_timestamp(self):
        stamp = object()
        self.ctrl.holdover_timestamp[HO_IFACE] = stamp
        self.ctrl.ptp4l_parent_pre_loss_class = '165'
        self.local_gnss_locked = False
        self.forwarded = None
        self.poll()
        self.assertIs(self.ctrl.holdover_timestamp[HO_IFACE], stamp)
        self.assertEqual(self.ctrl.ptp4l_parent_pre_loss_class, '165')


class TestFreerunConfirmationKeepsAnnounceFields(RefSwitchHarness):
    """While a 248 parent is being confirmed the held class keeps its fields."""

    def test_pending_248_sets_the_announce_hold(self):
        self.gm_class = '7'
        self.forwarded = _fwd('248', timeSource='0xa0',
                              currentUtcOffsetValid=0, timeTraceable=0,
                              frequencyTraceable=0)
        self.assertEqual(self.poll(), [])
        self.assertTrue(self.ctrl.ptp4l_reselect_hold)

    def test_confirmed_248_latches_the_parent_class(self):
        self.gm_class = '7'
        self.forwarded = _fwd('248', timeSource='0xa0',
                              currentUtcOffsetValid=0, timeTraceable=0,
                              frequencyTraceable=0)
        self.poll()
        self.ctrl.ptp4l_reselect_hold = False
        self.poll()
        self.assertEqual(self.ctrl.ptp4l_parent_pre_loss_class, '248')
        self.assertFalse(self.ctrl.ptp4l_reselect_hold)
