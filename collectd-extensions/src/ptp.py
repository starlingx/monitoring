#
# Copyright (c) 2019-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
############################################################################
#
# This file is the collectd 'Precision Time Protocol' Service Monitor.
#
# Algorithm:
#
# while not config ; check again
# while not init ; retry
# if startup
#   clear all ptp alarms
# if ptp enabled
#   if ptp not running
#     raise 'process' alarm
#  else
#     read grand master and current skew
#     if not controller and is grand master
#       raise 'no lock' alarm
#     if skew is out-of-tolerance
#       raise out-of-tolerance alarm
#
#
#  manage alarm state throught
#     retry on alarm state change failures
#     only make raise/clear alarm calls on severity state changes
#
############################################################################
import os
import json
import datetime
from collections import OrderedDict
import socket
import collectd
import configparser
import subprocess
import tsconfig.tsconfig as tsc
import plugin_common as pc
import re
from fm_api import constants as fm_constants
from fm_api import fm_api
from glob import glob
from oslo_utils import timeutils
from functools import lru_cache
from ptp_interface import Interface
from ptp_interface import resolve_parent_interface
import ptp_gnss_monitor as pm
from cgu_handler import CguHandler
from pynetlink import DeviceType
from pynetlink import LockStatus
from pynetlink import PinState
from pynetlink import PinType
import time

debug = False

# Fault manager API Object
api = fm_api.FaultAPIsV2()

PLUGIN_ALARMID = "100.119"

# name of the plugin - all logs produced by this plugin are prefixed with this
PLUGIN = 'ptp plugin'

# Service name
PTP = 'Precision Time Protocol (PTP)'

# PTP Interface Monitoring Interval in seconds
PLUGIN_AUDIT_INTERVAL = 30

# Sample Data 'type' and 'instance' database field values.
PLUGIN_TYPE = 'time_offset'
PLUGIN_TYPE_INSTANCE = 'nsec'

# Plugin configuration file
#
# This plugin looks for the timestamping mode in the ptp4l config file.
#   time_stamping           hardware
#

PLUGIN_CONF_TIMESTAMPING = 'time_stamping'

# dummy interface name
DUMMY_INTERFACE = 'dummy'

NANOSECONDS_IN_A_SECOND = 1000000000
NTP_EPOCH_OFFSET = 2208988800
leap_seconds_file = None

# Leap second flag management constants (seconds)
LEAP_BEFORE_EVENT = 12 * 3600   # 12 hours before the event
LEAP_AFTER_EVENT = 6 * 3600   # 6 hours after the event

# Leap-seconds file parse cache (mtime-based)
_leapfile_cache = {'filepath': None, 'mtime': 0, 'result': (None, None)}


def _get_os_release():
    os_release = '/etc/os-release'
    id = 'unknown'

    try:
        with open(os_release, 'r') as f:
            for l in f:
                if l.startswith('ID='):
                    id = l.rsplit('=')[1].replace('\n', '')
                    break

    except Exception as e:
        collectd.error(
            '%s failed to open %s (%s)' % (PLUGIN, os_release, str(e)))

    return id


def _get_ptpinstance_path():
    os_type = _get_os_release()
    if os_type == '\"centos\"':
        return '/etc/ptpinstance/'
    elif os_type == 'debian':
        return '/etc/linuxptp/ptpinstance/'
    else:
        collectd.error("%s unsupported OS type '%s'" % (PLUGIN, os_type))
        return ''


PTPINSTANCE_PATH = _get_ptpinstance_path()
PTPINSTANCE_CLOCK_CONF_FILE_PATTERN = PTPINSTANCE_PATH + 'clock-*.conf'
PTPINSTANCE_PTP4L_CONF_FILE_PATTERN = PTPINSTANCE_PATH + 'ptp4l-*.conf'
PTPINSTANCE_PHC2SYS_CONF_FILE_PATTERN = PTPINSTANCE_PATH + 'phc2sys-*.conf'
PTPINSTANCE_TS2PHC_CONF_FILE_PATTERN = PTPINSTANCE_PATH + 'ts2phc-*.conf'
PTPINSTANCE_GNSS_MONITOR_CONF_FILE_PATTERN = PTPINSTANCE_PATH + "gnss-monitor-*.conf"
PTPINSTANCE_INSTANCE_MONITORING_CONF_FILE_PATTERN = PTPINSTANCE_PATH + "instance-monitoring.conf"

# dpll-mgr status file (written by dpll-mgr on state transitions)
DPLL_MGR_STATUS_FILE = '/var/run/dpll_mgr/status.json'
DPLL_MGR_FORMAT_VERSION = 1

# dpll-mgr instance name discovered during init (singleton per host)
_dpll_mgr_instance_name = None
_dpll_mgr_holdover_level = -1  # Last-seen holdover level

# Map of dpll-mgr ts2phc gearshift channel UDS path -> gearshift key name
# ('ts2_0' / 'ts2_1'), built from the dpll-mgr JSON channels config during
# init. Used by the cc6-passthrough custody gate to resolve a
# fronthaul GM leader's disciplining ts2phc instance to the dpll-mgr gearshift
# channel whose DRIVE state proves custody.
_dpll_mgr_ts2phc_channel_by_uds = {}

# base_port of the dpll-mgr backhaul (ptp_bh) ptp4l instance.
# In State-2 (GNSS lost) the backhaul ptp4l disciplines THIS base_port's PHC via
# gearshift ptp_bh=DRIVE, while the GNSS ts2phc (ts2_0) parks. A fronthaul leader
# on this base_port therefore has its custody proven by ptp_bh=DRIVE, not by its
# ts2phc channel. None until the backhaul instance is identified at config parse.
_dpll_mgr_backhaul_base_port = None

# name of the dpll-mgr backhaul (ptp_bh) PTP4L instance
# (e.g. 'ptp01bh'), i.e. the one flagged is_managed_by_dpll_mgr. The backhaul's
# forwardable clockClass must be read by pmc FROM THIS ptp4l instance, NOT from
# the dpll-mgr/clock instance (_dpll_mgr_instance_name), which has no ptp4l UDS.
# None until the backhaul instance is identified at config parse.
_dpll_mgr_backhaul_instance = None

# DPLL input package labels (e.g. 'REF4P', 'REF0N') that dpll-mgr uses as
# time/phase references, from the dpll<N>.pin_priority_map entries in its
# config whose priority is below the disconnect sentinel. Used to detect a
# DPLL reference switch in progress. Empty until parsed.
_dpll_mgr_time_ref_labels = frozenset()

# zl3073x package labels of the two SyncE recovered-clock inputs. The driver
# generates the label from the chip input index, so it is the same on every
# board, unlike the pin type which comes from the board ACPI table.
ZL3073X_SYNCE_INPUT_LABELS = frozenset({'REF1P', 'REF1N'})


def _get_ptp_options_path():
    os_type = _get_os_release()
    if os_type == '\"centos\"':
        return '/etc/sysconfig'
    elif os_type == 'debian':
        return '/etc/default'
    else:
        collectd.error("%s unsupported OS type '%s'" % (PLUGIN, os_type))
        return ''


PTP_OPTIONS_PATH = _get_ptp_options_path()


PTP_INSTANCE_TYPE_PTP4L = 'ptp4l'
PTP_INSTANCE_TYPE_PHC2SYS = 'phc2sys'
PTP_INSTANCE_TYPE_TS2PHC = 'ts2phc'
PTP_INSTANCE_TYPE_CLOCK = 'clock'
PTP_INSTANCE_TYPE_GNSS_MONITOR = "gnss-monitor"
PTP_INSTANCE_TYPE_DPLL_MGR = 'dpll-mgr'

# Tools used by plugin
SYSTEMCTL = '/usr/bin/systemctl'
ETHTOOL = '/usr/sbin/ethtool'
PLUGIN_STATUS_QUERY_EXEC = '/usr/sbin/pmc'
PHC_CTL = '/usr/sbin/phc_ctl'

# Query PTP service administrative (enabled/disabled) state
#
# > systemctl is-enabled ptp4l
# enabled
# > systemctl disable ptp4l
# > systemctl is-enabled ptp4l
# disabled

SYSTEMCTL_IS_ENABLED_OPTION = 'is-enabled'
SYSTEMCTL_IS_ENABLED_RESPONSE = 'enabled'
SYSTEMCTL_IS_DISABLED_RESPONSE = 'disabled'

# Query PTP service activity (active=running / inactive) state
#
# > systemctl is-active ptp4l
# active
# > systemctl stop ptp4l
# > systemctl is-active ptp4l
# inactive

SYSTEMCTL_IS_ACTIVE_OPTION = 'is-active'
SYSTEMCTL_IS_ACTIVE_RESPONSE = 'active'
SYSTEMCTL_IS_INACTIVE_RESPONSE = 'inactive'

# Alarm Cause codes ; used to specify what alarm EID to assert or clear.
ALARM_CAUSE__NONE = 0
ALARM_CAUSE__PROCESS = 1
ALARM_CAUSE__OOT = 2
ALARM_CAUSE__NO_LOCK = 3
ALARM_CAUSE__UNSUPPORTED_HW = 4
ALARM_CAUSE__UNSUPPORTED_SW = 5
ALARM_CAUSE__UNSUPPORTED_LEGACY = 6
ALARM_CAUSE__GNSS_SIGNAL_LOSS = 7
ALARM_CAUSE__1PPS_SIGNAL_LOSS = 8
ALARM_CAUSE__TSPLL_CFG_MISMATCH = 9

# Phc2sys HA Alarm codes
ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_SELECTION_CHANGE = 20
ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_LOW_PRIORITY = 21
ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_LOSS = 22
ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_NO_LOCK = 23
ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_FORCED_SELECTION = 24

# Phc2sys UTC ahead of PHC (TAI) Alarm code
ALARM_CAUSE__PHC2SYS_UTC_AHEAD_OF_PHC = 25

# gnss-monitor Alarm codes
ALARM_CAUSE__GNSS_MONITOR_GNSS_SIGNAL_LOSS = 30
ALARM_CAUSE__GNSS_MONITOR_SATELLITE_COUNT = 31
ALARM_CAUSE__GNSS_MONITOR_SIGNAL_QUALITY_DB = 32

# dpll-mgr Alarm codes
ALARM_CAUSE__DPLL_MGR_HOLDOVER = 40

# dpll-mgr holdover tier to FM severity mapping
DPLL_MGR_HOLDOVER_SEVERITY = {
    0: fm_constants.FM_ALARM_SEVERITY_WARNING,   # ho_0
    1: fm_constants.FM_ALARM_SEVERITY_MINOR,     # ho_1
    2: fm_constants.FM_ALARM_SEVERITY_MAJOR,     # ho_2
    3: fm_constants.FM_ALARM_SEVERITY_CRITICAL,  # ho_3
}

# Run Phase
RUN_PHASE__INIT = 0
RUN_PHASE__DISABLED = 1
RUN_PHASE__NOT_RUNNING = 2
RUN_PHASE__SAMPLING = 3

# Clock Sync Out-Of-Tolerance thresholds (nsec)
OOT_MINOR_THRESHOLD = int(1000)
OOT_MAJOR_THRESHOLD = int(1000000)

# DPLL device status info
ICE_DEBUG_FS = '/sys/kernel/debug/ice/'

# clock states
CLOCK_STATE_INVALID = LockStatus.UNDEFINED
CLOCK_STATE_LOCKED = LockStatus.LOCKED
CLOCK_STATE_LOCKED_HO_ACQ = LockStatus.LOCKED_AND_HOLDOVER
CLOCK_STATE_HOLDOVER = LockStatus.HOLDOVER
CLOCK_STATE_UNLOCKED = LockStatus.UNLOCKED
# derived clock states
CLOCK_STATE_HOLDOVER_EXPIRED = "holdover-expired"
CLOCK_STATE_HOLDOVER_UNSTABLE = "holdover-unstable(freerun)"

# Synce Clock Generation Unit (CGU) input pin names
CGU_PIN_SDP22 = 'CVL-SDP22'
CGU_PIN_SDP20 = 'CVL-SDP20'
CGU_PIN_RCLKA = 'C827_0-RCLKA'
CGU_PIN_RCLKB = 'C827_0-RCLKB'
CGU_PIN_SMA1 = 'SMA1'
CGU_PIN_SMA2 = 'SMA2/U.FL2'
CGU_PIN_GNSS_1PPS = 'GNSS-1PPS'
CGU_PIN_SMA_OUTPUT = 'output'

VALID_CGU_PIN_NAMES = [
    CGU_PIN_SDP22,
    CGU_PIN_SDP20,
    CGU_PIN_RCLKA,
    CGU_PIN_RCLKB,
    CGU_PIN_SMA1,
    CGU_PIN_SMA2,
    CGU_PIN_GNSS_1PPS]

# DPLL Priority List
CGU_PINS_ORDERED_BY_PRIO = [
    CGU_PIN_GNSS_1PPS,
    CGU_PIN_SMA2,
    CGU_PIN_SMA1,
    CGU_PIN_SDP20,
    CGU_PIN_SDP22,
    CGU_PIN_RCLKA,
    CGU_PIN_RCLKB]

# PTP Clock Class
CLOCK_CLASS_6 = '6'      # T-GM connected to PRTC in locked mode
CLOCK_CLASS_7 = '7'      # T-GM in holdover, within holdover specification
CLOCK_CLASS_135 = '135'  # T-BC in holdover, within holdover specification
CLOCK_CLASS_165 = '165'  # T-BC in holdover, out of holdover specification
CLOCK_CLASS_140 = '140'  # T-GM in holdover, out of spec, Category 1 frequency
CLOCK_CLASS_150 = '150'  # T-GM in holdover, out of spec, Category 2 frequency
CLOCK_CLASS_160 = '160'  # T-GM in holdover, out of spec, Category 3 frequency
CLOCK_CLASS_248 = '248'  # T-GM in free-run mode

# cc6 passthrough (GNR-D State-2): when the node is a locked
# boundary clock to the PTP backhaul, forward the upstream GM's clockClass to
# the local fronthaul GM instances instead of advertising local holdover.
# Operator toggle (collectd monitoring-section param on the dpll-mgr instance),
# default enabled.
CLOCKCLASS_PASSTHROUGH_PARAM = 'clockclass_passthrough'
# Operator toggle (monitoring-section param on the dpll-mgr instance) for the
# extended-clockClass relay of G.8275.1 Table 2 NOTE 3. Default ENABLED: WRCP
# GNR-D hybrid timing domains are WRCP-managed end to end, so relaying the
# selected parent's degraded class is the spec-correct out-of-box behaviour.
# The toggle is the opt-out for a mixed domain containing third-party clocks
# that do not implement the extended-clockClass option.
CLOCKCLASS_EXTENDED_RELAY_PARAM = 'clockclass_extended_relay'
# Upper bound for holding the advertised class while the DPLL is switching to
# another live time reference (see _dpll_reference_switch_in_progress). The
# zl3073x takes about 10-12 s to lock a new reference. Past
# this bound the hold is dropped and the normal holdover decision applies, so
# a switch that never completes cannot hide a real holdover. Fixed in code, not
# an operator setting.
DPLL_REF_SWITCH_HOLD_MAX_SECONDS = 30
# dpll-mgr pin_priority_map priority that means "disconnected".
DPLL_MGR_PIN_PRIORITY_DISCONNECT = 15
# clockClass values that represent a genuinely locked/traceable upstream GM
# worth forwarding. Anything else (holdover/free-run/slave-only, i.e. >= 128
# per G.8275.1) means the backhaul is not a usable time source to pass through.
CLOCKCLASS_LOCKED_FORWARDABLE = frozenset(
    str(c) for c in range(6, 128))
# Extended out-of-holdover-spec classes a T-BC MAY relay per G.8275.1 Table 2
# NOTE 3 ("the clockClass range of a T-BC can be extended ... to 135, 140,
# 150, 160, 165, 248"). We relay the T-GM out-of-spec classes (140/150/160)
# and the T-BC out-of-spec class (165) from a still-SLAVE+gmPresent backhaul;
# these are forwarded ONLY when the operator toggle is enabled. 248 (free-run)
# and 255 (slave-only) are never relayed -- a lost parent falls back to the
# local T-BC holdover ladder instead. 135 (T-BC in-holdover, WITHIN spec) is
# deliberately NOT in this set: it is an in-spec class the local holdover
# ladder owns, not an extended out-of-spec class the relay opts into.
CLOCKCLASS_EXTENDED_FORWARDABLE = frozenset(('140', '150', '160', '165'))
# A parent in free-run (G.8275.1 Table 2: "T-GM or T-BC in free-run mode") is
# relayed as well: the T-BC reflects its parent downstream, so a fronthaul
# locked to a free-running backhaul GM must not keep advertising a locked
# class. 248 is a base T-BC class, not part of the extended option above, so it
# follows the passthrough toggle only. 255 (slave-only) is never relayed.
CLOCKCLASS_FREERUN_FORWARDABLE = frozenset(('248',))
# A 248 parent must be seen on this many consecutive polls before it is relayed.
# A GM that is restarting briefly advertises 248; relaying that blip would drop
# the downstream clocks into holdover. The advertised class is held meanwhile.
FREERUN_RELAY_CONFIRM_POLLS = 2

# Last good TIME_PROPERTIES_DATA_SET read from the backhaul receiver while the
# relay was active. A failed query for one poll reuses it instead of relaying
# the defaults (timeSource 0xa0, currentUtcOffsetValid 0). Dropped whenever the
# relay stops, so it can never outlive the backhaul lock it came from.
_bh_time_properties_cache = {}
# G.8275.1 Table 2 traceability flags, keyed by the forwarded clockClass. Per
# Table 2 NOTE 3 a T-BC reflects the selected parent's traceability flags
# downstream; the flags are a deterministic function of the advertised class.
# Locked/traceable classes (6..127) are time- and frequency-traceable. The
# out-of-holdover-spec extended classes are time-NON-traceable (PRTC time
# traceability is lost -- that is what makes them out-of-spec), and differ only
# in frequencyTraceable: 140 keeps a Category-1 frequency reference (TRUE),
# 150/160 do not (FALSE). For 165 (Table 2 Note 2, frequency-source dependent)
# a backhaul-sourced T-BC has no independent PRC physical-layer frequency input
# to assert, so frequencyTraceable is FALSE (the conservative, safe value). A
# missing key defaults to the locked (6..127) TRUE/TRUE case.
CLOCKCLASS_EXTENDED_TRACEABILITY = {
    '140': {'timeTraceable': False, 'frequencyTraceable': True},
    '150': {'timeTraceable': False, 'frequencyTraceable': False},
    '160': {'timeTraceable': False, 'frequencyTraceable': False},
    '165': {'timeTraceable': False, 'frequencyTraceable': False},
    # Free-run parent (Table 2): time-NON-traceable, and with no frequency
    # source to assert (Note 2) frequencyTraceable is FALSE.
    '248': {'timeTraceable': False, 'frequencyTraceable': False},
}
# dpll-mgr gearshift value that proves a ts2phc instance holds DRIVE custody.
GEARSHIFT_DRIVE = 'DRIVE'

# Time interval for holdover within spec (seconds)
# Holdover threshold is set to 4 hours to match the supported holdover time
# for Columbiaville NICs
HOLDOVER_THRESHOLD = 14400

LOCKED_TO_HOLDOVER_THRESHOLD_SECONDS = 300  # 5 minutes

PTP4L_SOURCE_EPRTC = 'ePRTC'
PTP4L_SOURCE_PRTC = 'PRTC'

# G.8275 values are obtained from
# https://www.itu.int/rec/T-REC-G.8275.1-202211-I/en
# See Table V.2 and Table V.3
G8275_CLOCK_ACCURACY_DEFAULT = '0xfe'
G8275_CLOCK_ACCURACY_PRTC = '0x20'
G8275_CLOCK_ACCURACY_EPRTC = '0x21'

G8275_OFFSET_SCALED_LOG_VARIANCE_DEFAULT = '0xffff'
G8275_OFFSET_SCALED_LOG_VARIANCE_PRTC = '0x4e5d'
G8275_OFFSET_SCALED_LOG_VARIANCE_EPRTC = '0x4b32'

G8275_TIME_SOURCE_DEFAULT = '0xa0'
G8275_TIME_SOURCE_GPS = '0x20'
G8275_TIME_SOURCE_PTP = '0x40'

G8275_PRC_LOCKED = {
    'ePRTC': {
        'clockAccuracy': G8275_CLOCK_ACCURACY_EPRTC,
        'offsetScaledLogVariance': G8275_OFFSET_SCALED_LOG_VARIANCE_EPRTC,
        'timeSource': G8275_TIME_SOURCE_GPS,
        'timeTraceable': True,
        'frequencyTraceable': True
    },
    'PRTC': {
        'clockAccuracy': G8275_CLOCK_ACCURACY_PRTC,
        'offsetScaledLogVariance': G8275_OFFSET_SCALED_LOG_VARIANCE_PRTC,
        'timeSource': G8275_TIME_SOURCE_GPS,
        'timeTraceable': True,
        'frequencyTraceable': True
    }
}

G8275_PRC_HOLDOVER = {
    'ePRTC': {
        'clockAccuracy': G8275_CLOCK_ACCURACY_DEFAULT,
        'offsetScaledLogVariance': G8275_OFFSET_SCALED_LOG_VARIANCE_DEFAULT,
        'timeSource': G8275_TIME_SOURCE_DEFAULT,
        'timeTraceable': True,
        'frequencyTraceable': True
    },
    'PRTC': {
        'clockAccuracy': G8275_CLOCK_ACCURACY_DEFAULT,
        'offsetScaledLogVariance': G8275_OFFSET_SCALED_LOG_VARIANCE_DEFAULT,
        'timeSource': G8275_TIME_SOURCE_DEFAULT,
        'timeTraceable': True,
        'frequencyTraceable': True
    }
}

G8275_PRC_FREERUN = {
    'ePRTC': {
        'clockAccuracy': G8275_CLOCK_ACCURACY_DEFAULT,
        'offsetScaledLogVariance': G8275_OFFSET_SCALED_LOG_VARIANCE_DEFAULT,
        'timeSource': G8275_TIME_SOURCE_DEFAULT,
        'timeTraceable': False,
        'frequencyTraceable': False
    },
    'PRTC': {
        'clockAccuracy': G8275_CLOCK_ACCURACY_DEFAULT,
        'offsetScaledLogVariance': G8275_OFFSET_SCALED_LOG_VARIANCE_DEFAULT,
        'timeSource': G8275_TIME_SOURCE_DEFAULT,
        'timeTraceable': False,
        'frequencyTraceable': False
    }
}

# sysfs paths
PTP_SYSFS_PATH = '/sys/class/net/%s/device/ptp/'
GNSS_SYSFS_PATH = '/sys/class/net/%s/device/gnss/%s'
USB_DEVICE_PATH = '/sys/bus/usb/devices/'
USB_TTY_DEVICE_PATH = USB_DEVICE_PATH + '*/*/tty/%s'
ZL3073X_SYSFS_PATH = '/sys/module/zl3073x'

# default phc2sys HA socket
PHC2SYS_HA_SOCKET_DEFAULT = '/var/run/phc2sys-phc-ha'

# regex pattern match
re_dict = re.compile(r'^(\w+)\s+(\w+)')
re_blank = re.compile(r'^\s*$')
re_keyval = re.compile(r'^\s*(\S+)\s+(\S+)')

# Instantiate the common plugin control object
obj = pc.PluginObject(PLUGIN, "")


# Create an alarm management class
class PTP_alarm_object:

    def __init__(self, source):
        self.severity = fm_constants.FM_ALARM_SEVERITY_CLEAR
        self.cause = fm_constants.ALARM_PROBABLE_CAUSE_50
        self.alarm = ALARM_CAUSE__NONE
        self.source = source
        self.raised = False
        self.reason = ''
        self.repair = ''
        self.eid = ''
        # Last value appended to the reason text for alarms whose reason
        # carries a changing value (e.g. clockClass for NO_LOCK). Used to
        # detect when an already-raised alarm must be re-asserted so the
        # reason text tracks the current value.
        self.last_reported_value = None


# Plugin specific control class and object.
class PTP_ctrl_object:

    def __init__(self, instance_type=PTP_INSTANCE_TYPE_PTP4L):
        self.instance_type = instance_type
        self.log_throttle_count = 0
        self.phase = 0
        self.holdover_timestamp = {}
        self.locked_timestamp = {}
        self.interface = None
        self.timing_instance = None
        self.phc2sys_ha_enabled = False
        self.prtc_present = False
        # disciplined by ts2phc either nmea or generic
        self.disciplined_by_ts2phc = False
        # Derived ptp4l instance: shares base_port with a reference ptp4l
        # instance (different domainNumber, same NIC/PHC). Clock quality
        # is forwarded from reference. Locked on first slave port observation
        # or ts2phc port ownership detection.
        self.is_derived_instance = None  # None=undetermined, True/False=locked
        self.is_managed_by_dpll_mgr = False
        self.reference_ptp4l_instance = None
        self.interface_list = []
        self.clock_ports = {}
        # placeholder for instance's monitoring section parameters
        # e.g. holdover and offset thresholds
        self.monitoring_parameters = {}

        # Ptp4l G.8275 variables
        self.ptp4l_prtc_type = PTP4L_SOURCE_PRTC
        self.ptp4l_current_utc_offset = 37
        self.ptp4l_current_utc_offset_valid = '0'
        self.ptp4l_clock_accuracy = None
        self.ptp4l_clock_class = CLOCK_CLASS_248
        self.ptp4l_time_traceable = '0'
        self.ptp4l_frequency_traceable = '0'
        self.ptp4l_clock_identity = None
        self.ptp4l_grandmaster_identity = None
        self.ptp4l_offset_scaled_log_variance = None
        self.ptp4l_prc_state = None
        self.ptp4l_ptp_source_state = None
        self.ptp4l_time_source = None
        # the backhaul GM dataset triple relayed THIS poll by
        # check_clock_class() (cc6/extended passthrough), or None. Reset every
        # poll at the top of the dispatch block; consumed by
        # handle_ptp4l_g8275_fields() to compose the two GM-dataset writers.
        self.ptp4l_relayed_triple = None
        # (clockClass, timeTraceable, frequencyTraceable, currentUtcOffsetValid)
        # last written while relaying the backhaul GM, or None. Lets a flag
        # change at an unchanged clockClass reach the fronthaul.
        self.ptp4l_relayed_flags = None
        # Consecutive polls on which the backhaul parent was in free-run (248);
        # gates the relay of 248 (see FREERUN_RELAY_CONFIRM_POLLS).
        self.ptp4l_freerun_parent_polls = 0
        # True for a poll in which check_clock_class() held the advertised
        # class during a DPLL reference switch. handle_ptp4l_g8275_fields()
        # then leaves the advertised announce dataset untouched, so the held
        # clockClass is not paired with a holdover clockAccuracy/OSLV/
        # timeSource. Reset every poll.
        self.ptp4l_reselect_hold = False
        # First poll at which a DPLL reference switch was seen for this leader
        # (bounds the reselect hold), or None.
        self.ptp4l_ref_switch_since = None
        # The genuine PARENT clockClass last seen while this leader was relaying
        # a backhaul GM (cc6/extended passthrough), latched so the T-BC holdover
        # ladder can gate 135-vs-165 on the PARENT's pre-loss class per G.8275.1
        # App. VII -- NOT on this leader's own last-advertised class (which, on a
        # consecutive-cycle re-run, is its own prior 165 and would wrongly skip
        # 135). Reset to None on any DPLL relock.
        self.ptp4l_parent_pre_loss_class = None
        self.ptp4l_utc_offset_nanoseconds = 37 * NANOSECONDS_IN_A_SECOND
        self.ptp4l_announce_settings = {}

        # Leap second state tracking (for state-transition logging)
        self._previous_leap_state = None

        # Alarm objects
        self.nolock_alarm_object = None
        self.process_alarm_object = None
        self.oot_alarm_object = None
        self.gnss_signal_loss_alarm_object = None
        self.pps_signal_loss_alarm_object = None
        self.phc2sys_clock_source_selection_change = None
        self.phc2sys_clock_source_low_priority = None
        self.phc2sys_clock_source_loss = None
        self.phc2sys_clock_source_no_lock = None
        self.phc2sys_clock_source_forced_selection = None
        self.phc2sys_utc_ahead_of_phc = None
        self.phc2sys_utc_ahead_of_phc_count = 0


# PTP crtl objects for each PTP instances
ptpinstances = {}
ordered_instances = OrderedDict()

# Track ethtool flow-type rule IDs per interface for PTP traffic blocking workaround
ethtool_rule_ids = {}

# Mapping of ptp interfaces to instances
ptpinterfaces = {}

# dpll status of each CGU input for GNSS
cgu_handler = CguHandler()

# Alarm object list, one entry for each interface/instance and alarm cause case
ALARM_OBJ_LIST = []


# UT verification utilities
def assert_all_alarms():
    for o in ALARM_OBJ_LIST:
        raise_alarm(o.alarm, o.source, 0)


def clear_all_alarms():
    for o in ALARM_OBJ_LIST:
        if clear_alarm(o.eid) is True:
            msg = 'cleared'
        else:
            msg = 'clear failed'
        collectd.info("%s %s:%s alarm %s" %
                      (PLUGIN, PLUGIN_ALARMID, o.eid, msg))


def print_alarm_object(o):
    collectd.info("%s Source:%s  Cause: %d  Severity:%s  Raised:%d" %
                  (PLUGIN,
                   o.source,
                   o.alarm,
                   o.severity,
                   o.raised))
    collectd.info("%s Entity:[%s]" % (PLUGIN, o.eid))
    collectd.info("%s Reason:[%s]" % (PLUGIN, o.reason))
    collectd.info("%s Repair:[%s]" % (PLUGIN, o.repair))


def print_alarm_objects():
    collectd.info("%s PTP Instances: %s" % (PLUGIN, ptpinstances))
    collectd.info("%s PTP Interfaces: %s" % (PLUGIN, ptpinterfaces))
    for o in ALARM_OBJ_LIST:
        print_alarm_object(o)

# List of interfaces used by PTP services
interfaces = {}


def create_interface(interface):
    if interface not in interfaces.keys():
        interfaces[interface] = Interface(interface)

# In most NICs, every physical or virtual port shares a single PTP
# hardware clock (PHC).  The interface that actually owns the PHC is
# referred to as the base port.
#
# You can identify the base port by checking for the presence of the
# directory:
#   /sys/class/net/<interface-name>/device/ptp/ptp*

# List of all base ports
base_ports = []

# maps an interface to NIC's base port
base_port_map = {}


def get_base_port(interface_name):
    base_port = base_port_map.get(interface_name, None)
    if base_port is None:
        base_port = compute_base_port(interface_name)
        base_port_map[interface_name] = base_port
    return base_port


def compute_base_port(interface_name):
    base_port = None
    if interface_name in interfaces.keys():
        interface = interfaces[interface_name]
        pci_slot = interface.get_pci_slot()
        family = interface.get_family()
        collectd.info("%s compute_base_port: %s pci_slot=%s family=%s"
                      % (PLUGIN, interface_name, pci_slot, family))
        if family == 'Granite Rapid-D':
            for base_port_name in base_ports:
                if base_port_name in interfaces.keys():
                    base_port_obj = interfaces[base_port_name]
                    if base_port_obj.get_family() == 'Granite Rapid-D':
                        base_port = base_port_name
                        break
        elif pci_slot:
            for base_port_name in base_ports:
                if base_port_name in interfaces.keys():
                    base_port_obj = interfaces[base_port_name]
                    if base_port_obj.get_pci_slot() == pci_slot[:-1] + '0':
                        base_port = base_port_name
                        break
        else:
            # Virtual/VLAN interfaces have no PCI device entry. Resolve via
            # the physical parent using sysfs lower_* symlinks, then retry
            # base port matching using the parent's PCI slot and family.
            parent = resolve_parent_interface(interface_name)
            if parent:
                create_interface(parent)
                parent_iface = interfaces.get(parent)
                if parent_iface:
                    pci_slot = parent_iface.get_pci_slot()
                    family = parent_iface.get_family()
                    collectd.info("%s compute_base_port: %s parent %s "
                                  "pci_slot=%s family=%s"
                                  % (PLUGIN, interface_name, parent,
                                     pci_slot, family))
                    if family == 'Granite Rapid-D':
                        for base_port_name in base_ports:
                            if base_port_name in interfaces.keys():
                                base_port_obj = interfaces[base_port_name]
                                if base_port_obj.get_family() == 'Granite Rapid-D':
                                    base_port = base_port_name
                                    break
                    elif pci_slot:
                        for base_port_name in base_ports:
                            if base_port_name in interfaces.keys():
                                base_port_obj = interfaces[base_port_name]
                                if base_port_obj.get_pci_slot() == pci_slot[:-1] + '0':
                                    base_port = base_port_name
                                    break
            if not base_port:
                collectd.info("%s compute_base_port: %s has no PCI slot and "
                              "no resolvable physical parent"
                              % (PLUGIN, interface_name))
    else:
        collectd.info("%s compute_base_port: %s not in interfaces dict"
                      % (PLUGIN, interface_name))
    collectd.info("%s compute_base_port: %s -> base_port=%s"
                  % (PLUGIN, interface_name, base_port))
    return base_port

# ts2phc_source_interfaces dictionary
#
# source_interface:primary_interface
ts2phc_source_interfaces = {}
ts2phc_instance_map = {}

# ts2phc source ('nmea'/'generic'/...) resolved PER base_port. A node may run
# more than one ts2phc instance of differing source (e.g. a dual-ts2phc GNR-D
# with an NMEA ts2phc on the E825 and a '-s generic' ts2phc on the E830); the
# source must therefore be resolved per base_port rather than from a single
# plugin-global value, which would otherwise reflect whichever ts2phc was read
# last.
ts2phc_source_by_base_port = {}


def get_ts2phc_source(base_port):
    """Return the ts2phc source disciplining this base_port.

    'nmea', 'generic', (or another '-s <src>' value), or None when no ts2phc
    disciplines the base_port. Replaces the former plugin-global
    obj.capabilities['ts2phc_source'] so that a node with more than one ts2phc
    instance classifies each leader by the source that actually disciplines it.
    """
    return ts2phc_source_by_base_port.get(base_port)


def register_ts2phc_source(base_port, source):
    """Record the ts2phc source for a base_port, deterministically.

    If two ts2phc instances of differing source register the same base_port,
    prefer 'nmea' over 'generic' (a base_port disciplined by any NMEA ts2phc is
    a PRTC source regardless of config read order) and log the conflict. This
    never resolves by read order and never silently overwrites -- that
    non-determinism is exactly what per-base_port resolution removes.
    """
    if base_port is None or not source:
        return
    existing = ts2phc_source_by_base_port.get(base_port)
    if existing is not None and existing != source:
        winner = 'nmea' if 'nmea' in (existing, source) else existing
        collectd.warning(
            "%s ts2phc source conflict on base_port %s: already '%s', now '%s'"
            " -- keeping '%s'" % (PLUGIN, base_port, existing, source, winner))
        ts2phc_source_by_base_port[base_port] = winner
        return
    ts2phc_source_by_base_port[base_port] = source

# List of timing instances
timing_instance_list = []

# interface:ptp_instance_name map
ptp4l_instance_map = {}

# base_port to list of ptp4l instance names sharing that base_port
base_port_to_ptp4l_instances = {}


def read_gnss_monitor_ptp_config():
    """read gnss-monitor-ptp conf files"""
    filenames = glob(PTPINSTANCE_GNSS_MONITOR_CONF_FILE_PATTERN)
    if len(filenames) == 0:
        collectd.debug(
            "%s No PTP conf file located for %s"
            % (PLUGIN, PTP_INSTANCE_TYPE_GNSS_MONITOR)
        )
    else:
        for filename in filenames:
            instance = TimingInstance(filename)
            ptpinstances[instance.instance_name] = None
            create_interface_alarm_objects(
                'dummy', instance.instance_name, PTP_INSTANCE_TYPE_GNSS_MONITOR
            )
            collectd.info("ptpinstances = %s" % ptpinstances)
            for device_path in instance.device_paths:
                create_interface_alarm_objects(
                    device_path, instance.instance_name, PTP_INSTANCE_TYPE_GNSS_MONITOR
                )

            ptpinstances[instance.instance_name].timing_instance = instance


# Phc2sys variables
phc2sys_source = None
phc2sys_sink = None


def read_files_for_timing_instances():
    """read phc2sys conf files"""
    global phc2sys_source
    global phc2sys_sink
    filenames = glob(PTPINSTANCE_PHC2SYS_CONF_FILE_PATTERN)
    if len(filenames) == 0:
        collectd.debug("%s No PTP conf file located for %s" %
                       (PLUGIN, "phc2sys"))
    else:
        for filename in filenames:
            instance_phc2sys_source = None
            instance = TimingInstance(filename)
            collectd.info("ptpinstances = %s" % ptpinstances)

            service_options = read_ptp_service_options(instance.instance_name,
                                                       PTP_INSTANCE_TYPE_PHC2SYS)
            if service_options:
                collectd.info(f"{PLUGIN} {instance.instance_name} "
                              f"service options {service_options}")

                matches = re.search('-s ([^\'" \t]+)', service_options)
                if matches:
                    phc2sys_source = instance_phc2sys_source = matches.group(1)
                if phc2sys_source:
                    collectd.info(f"{PLUGIN} phc2sys {instance.instance_name} "
                                  f"source is {phc2sys_source}")

                # As phc2sys default sink device is CLOCK_REALTIME, the
                # phc2sys_sink variable is initialized with this value.
                # If '-c' command line option is provided, the default
                # value is overwritten.
                phc2sys_sink = 'CLOCK_REALTIME'
                matches = re.search('-c ([^\'" \t]+)', service_options)
                if matches:
                    phc2sys_sink = matches.group(1)
                if phc2sys_sink:
                    collectd.info(f"{PLUGIN} phc2sys {instance.instance_name} "
                                  f"sink is {phc2sys_sink}")

            if 'ha_enabled' in instance.config['global'].keys() \
                    and instance.config['global']['ha_enabled'] == '1' \
                    and instance.interfaces:
                ptpinstances[instance.instance_name].phc2sys_ha_enabled = True
                collectd.info("%s Found HA enabled phc2sys instance %s" %
                              (PLUGIN, instance.instance_name))
            else:
                collectd.info("%s HA not enabled for instance %s, "
                              "using default monitoring"
                              % (PLUGIN, instance.instance_name))
                # Use instance_phc2sys_source from service options if available,
                # otherwise use first interface
                interface_to_use = instance_phc2sys_source if instance_phc2sys_source else (
                    list(instance.interfaces)[0] if instance.interfaces else 'dummy')
                create_interface_alarm_objects(interface_to_use, instance.instance_name)
                ptpinstances[instance.instance_name].instance_type = \
                    PTP_INSTANCE_TYPE_PHC2SYS
                ptpinstances[instance.instance_name].phc2sys_ha_enabled = False
            ptpinstances[instance.instance_name].timing_instance = instance

            for interface in instance.interfaces:
                collectd.info(f"{PLUGIN} phc2sys {instance.instance_name} "
                              f"source is {interface}")
                phc2sys_source = interface


def read_instance_monitoring_config():
    """read instance-monitoring.conf file"""
    filenames = glob(PTPINSTANCE_INSTANCE_MONITORING_CONF_FILE_PATTERN)
    if len(filenames) == 0:
        collectd.debug(
            f"{PLUGIN} No PTP conf file located for instance-monitoring.conf"
        )
    else:
        # Single match expected.
        filename = filenames[0]
        config = configparser.ConfigParser(delimiters=' ')
        config.read(filename)
        int_val_params_default = {
            "holdover_seconds": HOLDOVER_THRESHOLD,
            "offset_threshold_minor_nsec": OOT_MINOR_THRESHOLD,
            "offset_threshold_major_nsec": OOT_MAJOR_THRESHOLD,
            "locked_to_holdover_threshold_seconds": LOCKED_TO_HOLDOVER_THRESHOLD_SECONDS,
        }
        for ptp_instance_name in config.sections():
            if ptpinstances.get(ptp_instance_name, None):
                ptpinstances[ptp_instance_name].monitoring_parameters = dict(
                    config[ptp_instance_name]
                )
                for param in int_val_params_default.keys():
                    if param in ptpinstances[ptp_instance_name].monitoring_parameters.keys():
                        param_value = ptpinstances[ptp_instance_name].monitoring_parameters[param]
                        try:
                            ptpinstances[ptp_instance_name].monitoring_parameters[param] = int(
                                param_value
                            )
                        except ValueError as exc:
                            # Set to default in case of error
                            ptpinstances[ptp_instance_name].monitoring_parameters[param] = (
                                int_val_params_default[param]
                            )

                            collectd.error(
                                f"{PLUGIN} Reading PTP instance {ptp_instance_name}'s parameter "
                                f"{param} value:{param_value} from config file {filename} "
                                f"failed. error: {exc}. "
                                f"Using default value:{int_val_params_default[param]}"
                            )
                collectd.info(
                    f"{PLUGIN} PTP instance {ptp_instance_name}'s monitoring_parameters: "
                    f"{ptpinstances[ptp_instance_name].monitoring_parameters}"
                )


def _parse_dpll_mgr_time_ref_labels(config):
    """Return the DPLL package labels dpll-mgr uses as time references.

    dpll-mgr config 'dpll' holds one entry per DPLL device, each with a
    pin_priority_map such as 'GNSS_REF4P:12, SDP0_REF0N:0'. The key is
    <source>_<package label>; the package label (REF4P) is what the kernel
    DPLL netlink API reports as pin_package_label. Entries at the disconnect
    priority (15) are not references on that device. SyncE recovered-clock
    inputs are not in this map (they are configured under 'synce' and
    'dpll_policy'), so the result is the time/phase references only.
    """
    labels = set()
    dplls = config.get('dpll', {}) if isinstance(config, dict) else {}
    if not isinstance(dplls, dict):
        return labels
    for dev_cfg in dplls.values():
        if not isinstance(dev_cfg, dict):
            continue
        prio_map = dev_cfg.get('pin_priority_map')
        if not isinstance(prio_map, str):
            continue
        for entry in prio_map.split(','):
            name, _, prio = entry.strip().partition(':')
            name = name.strip()
            if not name or '_' not in name:
                continue
            try:
                if int(prio.strip()) >= DPLL_MGR_PIN_PRIORITY_DISCONNECT:
                    continue
            except ValueError:
                continue
            labels.add(name.rsplit('_', 1)[1])
    return labels


def read_dpll_mgr_config():
    """Read dpll-mgr config and set ctrl.is_managed_by_dpll_mgr flag."""
    # reset the per-read dpll-mgr globals up front, before the
    # no-files early-return, so a reconfig that removes the dpll-mgr/backhaul
    # instance clears stale values rather than leaving the previous read's
    # backhaul identity live (mirrors the _dpll_mgr_ts2phc_channel_by_uds reset
    # below). Stale globals here are the stale-global bug-class: _backhaul_forwardable
    # _clock_class and the State-2 custody check would otherwise keep trusting a
    # backhaul instance/base_port that no longer exists.
    global _dpll_mgr_instance_name
    global _dpll_mgr_backhaul_base_port
    global _dpll_mgr_backhaul_instance
    global _dpll_mgr_time_ref_labels
    _dpll_mgr_instance_name = None
    _dpll_mgr_backhaul_base_port = None
    _dpll_mgr_backhaul_instance = None
    _dpll_mgr_time_ref_labels = frozenset()

    filenames = glob(PTPINSTANCE_PATH + 'dpll-mgr-*.json')
    if not filenames:
        return

    # Extract dpll-mgr instance name (singleton per host)
    filename = filenames[0]
    basename = os.path.basename(filename)
    if basename.startswith('dpll-mgr-') and basename.endswith('.json'):
        _dpll_mgr_instance_name = basename[len('dpll-mgr-'):-len('.json')]

    # Collect the UDS address of the dpll-mgr backhaul channel ("ptp_bh").
    # Only the backhaul ptp4l is treated as dpll-mgr-managed for monitoring:
    # collectd must not write its GM fields and must judge its lock by its
    # own port/GM. Other dpll-mgr channels (fronthaul ptp4l, ts2phc, synce4l)
    # are not backhaul monitors and keep their normal collectd handling, so
    # match the "ptp_bh" channel specifically rather than every channel.
    backhaul_uds_paths = set()
    global _dpll_mgr_ts2phc_channel_by_uds
    _dpll_mgr_ts2phc_channel_by_uds = {}
    for filename in filenames:
        try:
            with open(filename, 'r') as f:
                config = json.load(f)
            channel_config = config.get('channels', {}).get('ptp_bh')
            if isinstance(channel_config, dict):
                uds = channel_config.get('call_channel', '')
                if uds.startswith('uds:'):
                    uds = uds[4:]
                if uds:
                    backhaul_uds_paths.add(uds)
            # Build the ts2phc gearshift-channel map. Each ts2_N
            # channel's call_channel UDS identifies the ts2phc instance whose
            # DRIVE custody collectd reads from status.json gearshift[ts2_N].
            for channel_name in ('ts2_0', 'ts2_1'):
                ts2_cfg = config.get('channels', {}).get(channel_name)
                if isinstance(ts2_cfg, dict):
                    ts2_uds = ts2_cfg.get('call_channel', '')
                    if ts2_uds.startswith('uds:'):
                        ts2_uds = ts2_uds[4:]
                    if ts2_uds:
                        _dpll_mgr_ts2phc_channel_by_uds[ts2_uds] = channel_name
            _dpll_mgr_time_ref_labels = frozenset(
                _dpll_mgr_time_ref_labels
                | _parse_dpll_mgr_time_ref_labels(config))
        except (json.JSONDecodeError, IOError) as exc:
            collectd.warning("%s Failed to parse dpll-mgr config %s: %s"
                             % (PLUGIN, filename, exc))

    if not backhaul_uds_paths:
        return

    # Mark the ptp4l instance whose UDS address is the dpll-mgr backhaul
    # channel UDS as dpll-mgr-managed. The UDS match is the authoritative
    # signal: it identifies the backhaul instance regardless of its ptp4l
    # operation mode (free-running in one mode, servoing in the other), so it
    # must not be further gated on free_running.
    for instance_name, ctrl in ptpinstances.items():
        if ctrl.instance_type != PTP_INSTANCE_TYPE_PTP4L:
            continue
        config = ctrl.timing_instance.config
        if config.has_section('global'):
            uds = config['global'].get('uds_address')
            if uds and uds in backhaul_uds_paths:
                ctrl.is_managed_by_dpll_mgr = True
                collectd.info("%s Instance %s managed by dpll-mgr (uds=%s)"
                              % (PLUGIN, instance_name, uds))
                # record the backhaul's base_port. In State-2
                # the backhaul ptp4l (ptp_bh=DRIVE) disciplines this PHC while the
                # GNSS ts2phc parks, so a fronthaul leader on this base_port has
                # custody proven by ptp_bh, not by its ts2phc channel.
                # (globals declared + reset at the top of this function)
                if ctrl.interface:
                    _dpll_mgr_backhaul_base_port = get_base_port(ctrl.interface)
                    collectd.info("%s dpll-mgr backhaul base_port=%s (%s)"
                                  % (PLUGIN, _dpll_mgr_backhaul_base_port,
                                     instance_name))
                # record the backhaul PTP4L instance NAME so
                # _backhaul_forwardable_clock_class queries this ptp4l (which has
                # the backhaul PARENT_DATA_SET/PORT_DATA_SET), not the dpll-mgr
                # clock instance (which has no ptp4l UDS -> empty pmc -> cc6
                # passthrough never fires).
                _dpll_mgr_backhaul_instance = instance_name

    # Register dpll-mgr instance in ptpinstances for process monitoring
    if _dpll_mgr_instance_name and _dpll_mgr_instance_name not in ptpinstances:
        # Create alarm objects first (create_interface_alarm_objects checks
        # ptpinstances — must be called before adding to ptpinstances)
        create_interface_alarm_objects(
            'dpll-mgr', _dpll_mgr_instance_name, PTP_INSTANCE_TYPE_DPLL_MGR)
        # Now the ctrl object is in ptpinstances (created inside the function)
        collectd.info("%s Registered dpll-mgr instance %s for "
                      "process monitoring" % (PLUGIN, _dpll_mgr_instance_name))


class AptsMgrStatus:
    """Reader for dpll-mgr /var/run/dpll_mgr/status.json with mtime caching.

    Used by collectd to monitor dpll-mgr managed instances. Reads the JSON
    status file written by dpll-mgr on state transitions. Caches parsed data
    and only re-reads when file mtime changes.
    """

    def __init__(self):
        self._cache = None
        self._mtime = 0

    def read(self):
        """Read status.json, using cache if file unchanged.

        Returns:
            dict: Parsed status data, or None if file missing/invalid.
        """
        try:
            mtime = os.path.getmtime(DPLL_MGR_STATUS_FILE)
            if mtime == self._mtime and self._cache is not None:
                return self._cache
            with open(DPLL_MGR_STATUS_FILE, 'r') as f:
                data = json.load(f)
            if data.get('format_version') != DPLL_MGR_FORMAT_VERSION:
                collectd.warning(
                    "%s dpll-mgr status.json unknown format_version: %s"
                    % (PLUGIN, data.get('format_version')))
                return None
            self._cache = data
            self._mtime = mtime
            return data
        except FileNotFoundError:
            return None
        except (json.JSONDecodeError, OSError) as exc:
            collectd.warning(
                "%s Failed to read dpll-mgr status: %s" % (PLUGIN, exc))
            return None


# Module-level dpll-mgr status reader instance
_dpll_mgr_status = AptsMgrStatus()


class ConfigDict:
    """ConfigParser-like object for ptp4l configuration with duplicate key support."""

    def __init__(self, data):
        if not isinstance(data, dict):
            raise TypeError("ConfigDict requires a dictionary")
        self._data = data

    def sections(self):
        return list(self._data.keys())

    def has_section(self, section):
        if not isinstance(section, str):
            raise TypeError("Section name must be a string")
        return section in self._data

    def __getitem__(self, section):
        if not isinstance(section, str):
            raise TypeError("Section name must be a string")
        if section not in self._data:
            raise KeyError(f"Section '{section}' not found")
        return self._data[section]

    def get_unicast_master_tables(self):
        """Return all unicast_master_table sections indexed by table_id"""
        tables = {}
        for section_name, section_data in self._data.items():
            if section_name.startswith('unicast_master_table_'):
                table_id = section_data.get('table_id', '0')
                tables[table_id] = section_data
        return tables


class TimingInstance:
    """The purpose of TimingInstance is to track the config and state data of a ptp instance.

    By supplying a config file path, a TimingInstance object will parse and store the instance
    configuration into a dict and provide functions for reading the state data for each instance.

    At this time, only the phc2sys instance type is in use, but some of the other basic instance
    functions have been defined for future enhancements.
    """

    def __init__(self, config_file_path) -> None:
        self.config_file_path = config_file_path
        self.interfaces = set()  # use a python set to prevent duplicates
        self.device_paths = (
            set()
        )  # set to hold device_path list from gnss-monitor instance
        self.config = {}  # dict of params from config file
        self.state = {}  # dict to hold the values read from pmc or cgu or gpsd

        # synce4l handling to be included when full synce4l support is implemented
        self.instance_types = [
            "clock",
            "phc2sys",
            "ptp4l",
            "ts2phc",
            PTP_INSTANCE_TYPE_GNSS_MONITOR,
        ]
        self.config_parsers_dict = {
            "clock": self.parse_clock_config,
            "phc2sys": self.parse_phc2sys_config,
            "ptp4l": self.parse_ptp4l_config,
            "ts2phc": self.parse_ts2phc_config,
            PTP_INSTANCE_TYPE_GNSS_MONITOR: self.parse_gnss_monitor_config,
        }

        self.state_setter_dict = {
            "phc2sys": self.set_phc2sys_state,
            PTP_INSTANCE_TYPE_GNSS_MONITOR: self.set_gnss_monitor_state,
        }

        # Determine instance name and type
        # Instance is guaranteed to be one of the valid types because that was checked in
        # read_files_for_timing_instances()
        for item in self.instance_types:
            pattern = item + '-(.*?)' + '.conf'
            try:
                instance = re.search(pattern, config_file_path).group(1)
            except AttributeError:
                instance = None
            if instance:
                collectd.info("%s Config file %s matches instance type %s"
                              % (PLUGIN, config_file_path, item))
                self.instance_type = item
                if item == PTP_INSTANCE_TYPE_GNSS_MONITOR:
                    self.instance_name = f"{item}-{instance}"
                else:
                    self.instance_name = instance

        # Select the appropriate parser to initialize self.interfaces/self.device_paths
        # and self.config
        self.parse_instance_config()

        if self.instance_type == PTP_INSTANCE_TYPE_PHC2SYS:
            self.init_phc2sys_ha_state()
        else:
            self.set_instance_state_data

    def parse_instance_config(self):
        # Select parser function from config_parsers_dict using instance_type as key
        # and run the parser
        collectd.info("%s Calling %s config parser for %s" % (
            PLUGIN, self.instance_type, self.config_file_path))
        self.config = self.config_parsers_dict[self.instance_type]()

    def set_instance_state_data(self):
        collectd.debug("%s Setting state for %s" %
                       (PLUGIN, self.instance_name))
        self.state = self.state_setter_dict[self.instance_type]()

    def config_to_dict(self, config):
        return {section: dict(config[section]) for section in config}

    def parse_gnss_monitor_config(self):
        config = pm.parse_gnss_monitor_config(self.config_file_path)
        collectd.info(f"{PLUGIN} parsing of {self.config_file_path}: {self.config_to_dict(config)}")
        try:
            self.device_paths = set(
                [
                    device_str.strip()
                    for device_str in config["global"]["devices"].split(" ")
                ]
            )
        except Exception as exc:
            collectd.error(
                "%s Reading devices from gnss-monitor config file %s failed. error: %s"
                % (PLUGIN, self.config_file_path, exc)
            )
        return config

    def set_gnss_monitor_state(self):
        collectd.debug(
            "%s Setting state for gnss-monitor instance %s" % (PLUGIN, self.instance_name)
        )
        state = {}
        for device_path in self.device_paths:
            collectd.info((
                f"{PLUGIN} instance {self.instance_name} reading gpsd data for"
                f" {device_path}"
            ))
            state[device_path] = pm.get_gps_data(device_path)
            collectd.info((
                f"{PLUGIN} instance {self.instance_name} device {device_path}"
                f" data: {state[device_path]}"
            ))
        return state

    def parse_clock_config(self) -> dict:
        # Clock config is not an .ini style format, parse it manually
        # Not currently used
        config = {}
        clock_config_lines = []
        with open(self.config_file_path, 'r') as infile:
            # Strip blank lines
            lines = filter(None, (line.rstrip() for line in infile))
            for line in lines:
                clock_config_lines.append(line.strip())
                if 'ifname' in line:
                    continue
                if 'base_port' in line:
                    interface = line.split(']')[0].split('[')[1]
                    if interface:
                        self.interfaces.add(interface)
                        config[interface] = {}

        for interface in self.interfaces:
            # Once we know the interfaces, we can iterate through the lines and collect the
            # parameters
            start = interface
            end = 'ifname'
            copy = False
            for line in clock_config_lines:
                if start in line:
                    copy = True
                    continue
                elif end in line:
                    copy = False
                elif copy:
                    config[interface].update(
                        {line.split()[0]: line.split()[1]})
        return config

    def parse_ptp4l_config(self):
        # Parse ptp4l configuration file with support for duplicate options and multiple sections
        # https://docs.python.org/3/library/configparser.html
        # You can access the parameters like so:
        # config['global']['parameter_name']
        # or
        # config['ens0f0']['parameter_name']
        # For duplicate options, values are returned as lists
        # For multiple unicast_master_table sections, they are indexed by table_id
        # Refer to test_ptp_config_parser.py for usage examples
        config_dict = {}
        current_section = None
        unicast_table_count = 0

        with open(self.config_file_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue

                if line.startswith('[') and line.endswith(']'):
                    section_name = line[1:-1]
                    if section_name == 'unicast_master_table':
                        # Handle multiple unicast_master_table sections
                        current_section = f'unicast_master_table_{unicast_table_count}'
                        unicast_table_count += 1
                    else:
                        current_section = section_name
                    config_dict[current_section] = {}
                elif current_section and ' ' in line:
                    parts = line.split(' ', 1)
                    if len(parts) == 2:
                        key, value = parts
                        if key in config_dict[current_section]:
                            # Convert to list for multiple values
                            if not isinstance(config_dict[current_section][key], list):
                                config_dict[current_section][key] = [config_dict[current_section][key]]
                            config_dict[current_section][key].append(value)
                        else:
                            config_dict[current_section][key] = value

        for item in config_dict.keys():
            # unicast_master_table and global are special sections in
            # ptp4l configs, and aren't interfaces.
            ignore_list = ['global']
            ignore_prefixes = ['unicast_master_table']
            if item not in ignore_list and not any(item.startswith(prefix) for prefix in ignore_prefixes):
                self.interfaces.add(item)

        return ConfigDict(config_dict)

    def parse_phc2sys_config(self):
        config = configparser.ConfigParser(delimiters=' ')
        config.read(self.config_file_path)
        for item in config.sections():
            if item != "global":
                self.interfaces.add(item)
        return config

    def parse_ts2phc_config(self):
        # Not currently used
        config = configparser.ConfigParser(delimiters=' ')
        config.read(self.config_file_path)
        for item in config.sections():
            # global is a special section in ts2phc configs, and is not
            # an interface.
            if item != "global":
                self.interfaces.add(item)
        return config

    def init_phc2sys_ha_state(self):
        # Special handling for HA phc2sys
        if 'ha_enabled' in self.config['global'].keys() \
                and self.config['global']['ha_enabled'] == '1':

            # Set phc2sys communication socket
            self.phc2sys_com_socket = self.config['global'].get(
                'ha_phc2sys_com_socket',
                PHC2SYS_HA_SOCKET_DEFAULT)

            # Select the appropriate function to set instance state
            collectd.info("Initializing %s instance %s" %
                          (self.instance_type, self.instance_name))
            self.set_instance_state_data()

            # Add a state field to track the highest source priority value
            self.state['highest_source_priority'] = 0

            # Create alarm objects
            for interface in self.interfaces:
                create_interface_alarm_objects(interface, self.instance_name,
                                               PTP_INSTANCE_TYPE_PHC2SYS)

                # Set the highest source priority
                source_priority = int(self.config[interface]['ha_priority'])
                if source_priority > self.state['highest_source_priority']:
                    self.state['highest_source_priority'] = source_priority

    def set_phc2sys_state(self):
        collectd.debug("%s Setting state for phc2sys instance %s" %
                       (PLUGIN, self.instance_name))
        state = self.state
        state["phc2sys_source_interface"] = self.query_phc2sys_socket(
            "clock source", self.phc2sys_com_socket
        )
        state["phc2sys_forced_lock"] = self.query_phc2sys_socket(
            "forced lock", self.phc2sys_com_socket
        )
        state["phc2sys_valid_sources"] = self.query_phc2sys_socket(
            "valid sources", self.phc2sys_com_socket
        )
        return state

    def query_phc2sys_socket(self, query, unix_socket=None):
        if unix_socket:
            try:
                client_socket = socket.socket(
                    socket.AF_UNIX, socket.SOCK_STREAM)
                client_socket.connect(unix_socket)
                client_socket.send(query.encode())
                response = client_socket.recv(1024)
                response = response.decode()
                if response == "None":
                    response = None
                return response
            except ConnectionRefusedError as err:
                collectd.info("%s Error connecting to phc2sys socket for instance %s: %s" % (
                    PLUGIN, self.instance_name, err))
                return None
            except FileNotFoundError as err:
                collectd.info("%s Error connecting to phc2sys socket for instance %s: %s" % (
                    PLUGIN, self.instance_name, err))
                return None
            finally:
                if hasattr(client_socket, 'close'):
                    client_socket.close()
        else:
            collectd.warning(
                "%s No socket path supplied for instance %s" % (PLUGIN, self.instance_name))
            return None


#####################################################################
#
# Name       : get_alarm_object
#
# Description: Search the alarm list based on the alarm cause
#              code and source.
#
# Returns    : Alarm object if found ; otherwise None
#
#####################################################################
def get_alarm_object(alarm, source=None):
    """Alarm object lookup"""

    for o in ALARM_OBJ_LIST:
        # print_alarm_object(o)
        if o.alarm == alarm:
            if not source or o.source == source:
                return o

    collectd.info("%s alarm object lookup failed ; %d:%s" %
                  (PLUGIN, alarm, source))
    return None


#####################################################################
#
# Name       : clear_alarm
#
# Description: Clear the ptp alarm with the specified entity ID.
#
# Returns    : True if operation succeeded
#              False if there was an error exception.
#
# Assumptions: Caller can decide to retry based on return status.
#
#####################################################################
def clear_alarm(eid):
    """Clear the ptp alarm with the specified entity ID"""

    try:
        if api.clear_fault(PLUGIN_ALARMID, eid) is True:
            collectd.info("%s %s:%s alarm cleared" %
                          (PLUGIN, PLUGIN_ALARMID, eid))
        else:
            collectd.info("%s %s:%s alarm already cleared" %
                          (PLUGIN, PLUGIN_ALARMID, eid))
        return True

    except Exception as ex:
        collectd.error("%s 'clear_fault' exception ; %s:%s ; %s" %
                       (PLUGIN, PLUGIN_ALARMID, eid, ex))
        return False


#####################################################################
#
# Name       : raise_alarm
#
# Description: Assert a specific PTP alarm based on the alarm cause
#              code and source.
#
#              Handle special case cause codes
#              Handle failure to raise fault
#
# Assumptions: Short circuited Success return if the alarm is
#              already known to be asserted.
#
# Returns    : False on Failure
#               True on Success
#
#####################################################################
def raise_alarm(alarm_cause,
                source=None,
                data=0,
                alarm_object=None,
                alarm_state=fm_constants.FM_ALARM_STATE_SET):
    """Assert a cause based PTP alarm"""

    collectd.debug("%s Raising Alarm %d" % (PLUGIN, alarm_cause))

    if not alarm_object:
        alarm = get_alarm_object(alarm_cause, source)
    else:
        alarm = alarm_object

    if alarm is None:
        # log created for None case in the get_alarm_object util
        return True

    # copy the reason as it might be updated for the OOT,
    # most typical, case.
    reason = alarm.reason

    # Handle some special cases
    #

    if alarm_cause == ALARM_CAUSE__OOT:
        # If this is an out of tolerance alarm then add the
        # out of tolerance reading to the reason string before
        # asserting the alarm.
        #
        # Keep the alarm updated with the latest sample reading
        # and severity even if its already asserted.
        if abs(float(data)) > 100000000000:
            reason += 'more than 100 seconds'
        elif abs(float(data)) > 10000000000:
            reason += 'more than 10 seconds'
        elif abs(float(data)) > 1000000000:
            reason += 'more than 1 second'
        elif abs(float(data)) > 1000000:
            reason += str(abs(int(data)) / 1000000)
            reason += ' millisecs'
        elif abs(float(data)) > 1000:
            reason += str(abs(int(data)) / 1000)
            reason += ' microsecs'
        else:
            reason += str(float(data))
            reason += ' ' + PLUGIN_TYPE_INSTANCE

        # Also add configured threshold to the reason
        ctrl = ptpinstances[source]
        reason += (
            f" (configured threshold: minor:{ctrl.monitoring_parameters['offset_threshold_minor_nsec']} "
            f"nsec, major:{ctrl.monitoring_parameters['offset_threshold_major_nsec']} nsec)"
        )

    elif alarm_cause == ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_NO_LOCK:
        # The reason carries the current gm clockClass, which can change
        # while the alarm stays raised (e.g. 6 -> 7 -> 140). Keep the alarm
        # reason updated with the latest clockClass even when already raised,
        # but avoid re-asserting the fault on every poll when it is unchanged.
        if alarm.raised is True and str(data) == str(alarm.last_reported_value):
            return True
        reason += ' clockClass: ' + str(data)
        alarm.last_reported_value = data

    elif alarm.raised is True:
        # If alarm already raised then exit.
        #
        # All other alarms are a Major so there is no need to
        # track a change in severity and update accordingly.
        return True

    elif alarm_cause == ALARM_CAUSE__PROCESS:
        reason += f"PTP service {data} enabled but not running"
        alarm.repair += (
            f"enable service with: systemctl start {data}. "
            "If it still persists: Check host hardware reference manual "
            f"to verify the provisioned {PTP} '{obj.mode}' time stamping "
            "mode is supported by this host."
        )

    elif alarm_cause in [
        ALARM_CAUSE__1PPS_SIGNAL_LOSS,
        ALARM_CAUSE__GNSS_SIGNAL_LOSS,
        ALARM_CAUSE__GNSS_MONITOR_GNSS_SIGNAL_LOSS,
        ALARM_CAUSE__GNSS_MONITOR_SATELLITE_COUNT,
        ALARM_CAUSE__GNSS_MONITOR_SIGNAL_QUALITY_DB,
    ]:
        reason += ' state: ' + str(data)

    elif alarm_cause == ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_LOW_PRIORITY:
        reason += ' interface: ' + str(data)

    elif alarm_cause == ALARM_CAUSE__PHC2SYS_UTC_AHEAD_OF_PHC:
        reason += ' offset: %.0f ns' % abs(float(data))

    try:
        fault = fm_api.Fault(
            alarm_id=PLUGIN_ALARMID,
            alarm_state=alarm_state,
            entity_type_id=fm_constants.FM_ENTITY_TYPE_HOST,
            entity_instance_id=alarm.eid,
            severity=alarm.severity,
            reason_text=reason,
            alarm_type=obj.alarm_type,
            probable_cause=alarm.cause,
            proposed_repair_action=alarm.repair,
            service_affecting=False,  # obj.service_affecting,
            suppression=True)  # obj.suppression)

        alarm_uuid = api.set_fault(fault)
        if pc.is_uuid_like(alarm_uuid) is False:

            # Don't _add_unreachable_server list if the fm call failed.
            # That way it will be retried at a later time.
            collectd.error("%s 'set_fault' failed ; %s:%s ; %s" %
                           (PLUGIN, PLUGIN_ALARMID, alarm.eid, alarm_uuid))
            return False

        else:
            collectd.info("%s %s:%s:%s alarm raised" %
                          (PLUGIN, PLUGIN_ALARMID, alarm.eid, alarm.severity))
            alarm.raised = True
            return True

    except Exception as ex:
        collectd.error("%s 'set_fault' exception ; %s:%s:%s ; %s" %
                       (PLUGIN,
                        PLUGIN_ALARMID,
                        alarm.eid,
                        alarm.severity,
                        ex))
    return False


#####################################################################
#
# Name       : create_interface_alarm_objects
#
# Description: Create alarm objects for specified interface
#
#####################################################################
def create_interface_alarm_objects(interface, instance=None, instance_type=PTP_INSTANCE_TYPE_PTP4L):
    """Create alarm objects"""

    collectd.info("%s Alarm Object Create: Interface:%s, Instance: %s " %
                  (PLUGIN, interface, instance))

    if instance and not ptpinstances.get(instance, None):
        ctrl = PTP_ctrl_object(instance_type)
        ctrl.interface = interface
        o = PTP_alarm_object(instance)
        o.alarm = ALARM_CAUSE__PROCESS
        o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
        o.reason = obj.hostname + ' '
        o.repair = obj.hostname + ' '
        o.eid = obj.base_eid + '.instance=' + instance + '.ptp'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_UNKNOWN  # 'unknown'
        ALARM_OBJ_LIST.append(o)
        ctrl.process_alarm_object = o

        o = PTP_alarm_object(instance)
        o.alarm = ALARM_CAUSE__OOT
        o.severity = fm_constants.FM_ALARM_SEVERITY_CLEAR
        o.reason = obj.hostname + ' '
        o.reason += PTP + " clocking is out of tolerance by "
        o.repair = "Check quality of the clocking network"
        o.eid = obj.base_eid + '.instance=' + instance + '.ptp=out-of-tolerance'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_50  # THRESHOLD CROSS
        ALARM_OBJ_LIST.append(o)
        ctrl.oot_alarm_object = o

        o = PTP_alarm_object(instance)
        o.alarm = ALARM_CAUSE__NO_LOCK
        o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
        o.reason = obj.hostname
        o.reason += ' is not locked to remote PTP Grand Master'
        o.repair = 'Check network'
        o.eid = obj.base_eid + '.instance=' + instance + '.ptp=no-lock'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_51  # timing-problem
        ALARM_OBJ_LIST.append(o)
        ctrl.nolock_alarm_object = o

        o = PTP_alarm_object(instance)
        o.alarm = ALARM_CAUSE__DPLL_MGR_HOLDOVER
        o.severity = fm_constants.FM_ALARM_SEVERITY_WARNING
        o.reason = obj.hostname
        o.reason += ' DPLL holdover — timing reference lost'
        o.repair = 'Check GNSS antenna connection and PTP network'
        o.eid = obj.base_eid + '.instance=' + instance + '.ptp=holdover'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_51  # timing-problem
        ALARM_OBJ_LIST.append(o)
        ctrl.holdover_alarm_object = o

        o = PTP_alarm_object(interface)
        # Ts2phc allows only a single GNSS source, create a single alarm obj for it
        o.alarm = ALARM_CAUSE__GNSS_SIGNAL_LOSS
        o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
        o.reason = obj.hostname
        o.reason += ' GNSS signal loss'
        o.repair = 'Check network'
        o.eid = obj.base_eid + '.interface=' + interface + '.ptp=GNSS-signal-loss'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_29  # loss-of-signal
        ALARM_OBJ_LIST.append(o)
        ctrl.gnss_signal_loss_alarm_object = o

        o = PTP_alarm_object(instance)
        # Clock source selection change
        o.alarm = ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_SELECTION_CHANGE
        o.severity = fm_constants.FM_ALARM_SEVERITY_WARNING
        o.reason = obj.hostname
        o.reason += ' phc2sys HA source selection algorithm selected secondary source'
        o.repair += 'Check network'
        o.eid = obj.base_eid + '.interface=' + interface + '.phc2sys=source-failover'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_51  # timing-problem
        ALARM_OBJ_LIST.append(o)
        ctrl.phc2sys_clock_source_selection_change = o

        o = PTP_alarm_object(instance)
        # No clock source
        o.alarm = ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_LOSS
        o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
        o.reason = obj.hostname
        o.reason += ' phc2sys HA has no source clock'
        o.repair += 'Check phc2sys configuration'
        o.eid = obj.base_eid + '.phc2sys=' + instance + '.phc2sys=no-source-clock'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_7  # 'config error'
        ALARM_OBJ_LIST.append(o)
        ctrl.phc2sys_clock_source_loss = o

        o = PTP_alarm_object(instance)
        # Forced source selection
        o.alarm = ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_FORCED_SELECTION
        o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
        o.reason = obj.hostname
        o.reason += ' phc2sys HA automatic source selection has been disabled. '
        o.reason += 'Secondary clock sources will not be used.'
        o.repair += 'Check phc2sys configuration'
        o.eid = obj.base_eid + '.phc2sys=' + instance + '.phc2sys=forced-clock-selection'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_UNKNOWN
        ALARM_OBJ_LIST.append(o)
        ctrl.phc2sys_clock_source_forced_selection = o

        o = PTP_alarm_object(instance)
        # Source clock low priority
        o.alarm = ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_LOW_PRIORITY
        o.severity = fm_constants.FM_ALARM_SEVERITY_MINOR
        o.reason = obj.hostname
        o.reason += ' phc2sys HA has selected a lower priority clock source.'
        o.repair += 'Check network'
        o.eid = obj.base_eid + '.phc2sys=' + instance + \
            '.phc2sys=source-clock-low-priority'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_UNKNOWN
        ALARM_OBJ_LIST.append(o)
        ctrl.phc2sys_clock_source_low_priority = o

        o = PTP_alarm_object(instance)
        # UTC (system clock) ahead of PHC (TAI source clock)
        o.alarm = ALARM_CAUSE__PHC2SYS_UTC_AHEAD_OF_PHC
        o.severity = fm_constants.FM_ALARM_SEVERITY_WARNING
        o.reason = obj.hostname
        o.reason += ' phc2sys system clock (UTC) is ahead of source clock PHC (TAI)'
        o.repair = 'Check PTP clock synchronization and phc2sys configuration'
        o.eid = obj.base_eid + '.phc2sys=' + instance + \
            '.phc2sys=utc-ahead-of-phc'
        o.cause = fm_constants.ALARM_PROBABLE_CAUSE_51  # timing-problem
        ALARM_OBJ_LIST.append(o)
        ctrl.phc2sys_utc_ahead_of_phc = o

        ptpinstances[instance] = ctrl

    if interface and not ptpinterfaces.get(interface, None):
        # Create required interface based alarm objects for supplied interface
        if instance_type != PTP_INSTANCE_TYPE_GNSS_MONITOR:
            o = PTP_alarm_object(interface)
            # 1-PPS signal loss
            o.alarm = ALARM_CAUSE__1PPS_SIGNAL_LOSS
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname
            o.reason += ' 1PPS signal loss'
            o.repair = 'Check network'
            o.eid = obj.base_eid + '.interface=' + interface + '.ptp=1PPS-signal-loss'
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_29  # loss-of-signal
            ALARM_OBJ_LIST.append(o)

            o = PTP_alarm_object(interface)
            # Clock source selection change
            o.alarm = ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_SELECTION_CHANGE
            o.severity = fm_constants.FM_ALARM_SEVERITY_WARNING
            o.reason = obj.hostname
            o.reason += ' phc2sys HA source selection algorithm selected new active source'
            o.repair += 'Check network'
            o.eid = obj.base_eid + '.phc2sys=' + instance + '.interface=' + interface\
                + '.phc2sys=source-failover'
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_51  # timing-problem
            ALARM_OBJ_LIST.append(o)

            o = PTP_alarm_object(interface)
            # Source clock no lock
            o.alarm = ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_NO_LOCK
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname
            o.reason += ' phc2sys HA source clock is not locked to a PRC'
            o.repair += 'Check network and ptp4l configuration'
            o.eid = obj.base_eid + '.phc2sys=' + instance + '.interface=' + interface + \
                '.phc2sys=source-clock-no-prc-lock'
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_29  # loss-of-signal
            ALARM_OBJ_LIST.append(o)

            o = PTP_alarm_object(interface)
            o.alarm = ALARM_CAUSE__TSPLL_CFG_MISMATCH
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname
            o.reason += ' tspll_cfg active state does not match configured value;'
            o.reason += ' NIC frequency reference may be incorrect'
            o.repair = 'Check that the NIC interface supports tspll_cfg (primary E825 NIC).'
            o.repair += ' If using TIME_REF mode, verify CGU/tspll_cfg sysfs is available'
            o.repair += ' and the requested frequency and clock source were applied successfully.'
            o.eid = obj.base_eid + '.interface=' + interface + '.ptp=tspll-cfg-mismatch'
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_7  # config error
            ALARM_OBJ_LIST.append(o)

            o = PTP_alarm_object(interface)
            o.alarm = ALARM_CAUSE__UNSUPPORTED_HW
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname + " '" + interface + "' does not support "
            o.reason += PTP + ' Hardware timestamping'
            o.repair = 'Check host hardware reference manual to verify PTP '
            o.repair += 'Hardware timestamping is supported by this interface'
            o.eid = obj.base_eid + '.ptp=' + interface
            o.eid += '.unsupported=hardware-timestamping'
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_7  # 'config error'
            ALARM_OBJ_LIST.append(o)

            o = PTP_alarm_object(interface)
            o.alarm = ALARM_CAUSE__UNSUPPORTED_SW
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname + " '" + interface + "' does not support "
            o.reason += PTP + ' Software timestamping'
            o.repair = 'Check host hardware reference manual to verify PTP '
            o.repair += 'Software timestamping is supported by this interface'
            o.eid = obj.base_eid + '.ptp=' + interface
            o.eid += '.unsupported=software-timestamping'
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_7  # 'config error'
            ALARM_OBJ_LIST.append(o)

            o = PTP_alarm_object(interface)
            o.alarm = ALARM_CAUSE__UNSUPPORTED_LEGACY
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname + " '" + interface + "' does not support "
            o.reason += PTP + " Legacy timestamping"
            o.repair = 'Check host hardware reference manual to verify PTP '
            o.repair += 'Legacy or Raw Clock is supported by this host'
            o.eid = obj.base_eid + '.ptp=' + interface
            o.eid += '.unsupported=legacy-timestamping'
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_7  # 'config error'
            ALARM_OBJ_LIST.append(o)
        else:  # instance_type == PTP_INSTANCE_TYPE_GNSS_MONITOR
            # Create gnss-monitor instance specific required device_path based alarm
            # objects for supplied interface (here interface means device_path e.g. /dev/gnss0)
            o = PTP_alarm_object(interface)
            o.alarm = ALARM_CAUSE__GNSS_MONITOR_GNSS_SIGNAL_LOSS
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname
            o.reason += " GNSS signal loss"
            o.repair += "Check network"
            o.eid = (
                obj.base_eid
                + ".gnss-monitor="
                + instance
                + ".device_path="
                + interface
                + ".ptp=GNSS-signal-loss"
            )
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_29  # loss-of-signal
            ALARM_OBJ_LIST.append(o)

            o = PTP_alarm_object(interface)
            o.alarm = ALARM_CAUSE__GNSS_MONITOR_SATELLITE_COUNT
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname
            o.reason += " GNSS satellite count below threshold"
            o.repair += "Check network"
            o.eid = (
                obj.base_eid
                + ".gnss-monitor="
                + instance
                + ".device_path="
                + interface
                + ".ptp=GNSS-satellite-count"
            )
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_50  # THRESHOLD CROSS
            ALARM_OBJ_LIST.append(o)

            o = PTP_alarm_object(interface)
            o.alarm = ALARM_CAUSE__GNSS_MONITOR_SIGNAL_QUALITY_DB
            o.severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
            o.reason = obj.hostname
            o.reason += " GNSS signal quality db below threshold"
            o.repair += "Check network"
            o.eid = (
                obj.base_eid
                + ".gnss-monitor="
                + instance
                + ".device_path="
                + interface
                + ".ptp=GNSS-signal-quality-db"
            )
            o.cause = fm_constants.ALARM_PROBABLE_CAUSE_50  # THRESHOLD CROSS
            ALARM_OBJ_LIST.append(o)

        # Add interface to ptpinterfaces dict if not present
        ptpinterfaces[interface] = []

    # Map instance to ptp interface
    ptpinterfaces[interface].append(instance)


#####################################################################
#
# Name       : read_timestamp_mode
#
# Description: Refresh the timestamping mode if it changes
#
#####################################################################
def read_timestamp_mode(conf_file):
    """Load timestamping mode"""

    if os.path.exists(conf_file):
        current_mode = obj.mode
        with open(conf_file, 'r') as infile:
            for line in infile:
                if PLUGIN_CONF_TIMESTAMPING in line:
                    obj.mode = line.split()[1].strip('\n')
                    break

        if obj.mode:
            if obj.mode != current_mode:
                collectd.info("%s Timestamping Mode: %s" %
                              (PLUGIN, obj.mode))
        else:
            collectd.error("%s failed to get Timestamping Mode from %s" %
                           (PLUGIN, conf_file))
    else:
        collectd.error("%s failed to load ptp4l configuration from %s" %
                       (PLUGIN, conf_file))
        obj.mode = None


def query_pmc(instance, query_string, uds_address=None, query_action='GET') -> dict:
    ctrl = ptpinstances[instance]
    data = {}
    query = query_action + ' ' + query_string
    if uds_address:
        try:
            data = subprocess.check_output([PLUGIN_STATUS_QUERY_EXEC, '-s', uds_address,
                                            '-u', '-b', '0', query]).decode()
        except subprocess.CalledProcessError as err:
            collectd.warning("%s Failed to query pmc: %s" % (PLUGIN, err))
            return data
    else:
        conf_file = (PTPINSTANCE_PATH + ctrl.instance_type +
                     '-' + instance + '.conf')
        try:
            data = subprocess.check_output([PLUGIN_STATUS_QUERY_EXEC, '-f', conf_file,
                                            '-u', '-b', '0', query]).decode()
        except subprocess.CalledProcessError as err:
            collectd.warning("%s Failed to query pmc: %s" % (PLUGIN, err))
            return data

    # Save all parameters in an ordered dict
    query_results_dict = OrderedDict()
    obj.resp = data.split('\n')
    for line in obj.resp:
        if not (query_string in line):
            # match key value array pairs
            match = re_keyval.search(line)
            if match:
                k = match.group(1)
                v = match.group(2)
                query_results_dict[k] = v
    return query_results_dict


def query_pmc_indexed(instance, query_string, uds_address=None, query_action='GET') -> dict:
    ctrl = ptpinstances[instance]
    data = {}
    query = query_action + ' ' + query_string
    if uds_address:
        try:
            data = subprocess.check_output([PLUGIN_STATUS_QUERY_EXEC, '-s', uds_address,
                                            '-u', '-b', '0', query]).decode()
        except subprocess.CalledProcessError as err:
            collectd.warning(f"{PLUGIN} Failed to query pmc: {err}")
            return data
    else:
        conf_file = (PTPINSTANCE_PATH + ctrl.instance_type +
                     '-' + instance + '.conf')
        try:
            data = subprocess.check_output([PLUGIN_STATUS_QUERY_EXEC, '-f', conf_file,
                                            '-u', '-b', '0', query]).decode()
        except subprocess.CalledProcessError as err:
            collectd.warning(f"{PLUGIN} Failed to query pmc: {err}")
            return data

    # Save all parameters in an ordered dict
    query_results_dict = OrderedDict()
    index = None
    obj.resp = data.split('\n')
    for line in obj.resp:
        if 'sending' not in line:
            if query_string in line:
                index = line.lstrip().split(' ')[0]
                query_results_dict[index] = {}
            else:
                # match key value array pairs
                match = re_keyval.search(line)
                if match:
                    k = match.group(1)
                    v = match.group(2)
                    query_results_dict[index][k] = v
    return query_results_dict


def read_ptp4l_config():
    """read ptp4l conf files"""
    global ptp4l_instance_map
    filenames = glob(PTPINSTANCE_PTP4L_CONF_FILE_PATTERN)
    if len(filenames) == 0:
        collectd.debug("%s No PTP conf file configured" % PLUGIN)
    else:
        for filename in filenames:
            instance = TimingInstance(filename)
            instance_name = instance.instance_name
            ptpinstances[instance_name] = None
            if instance.interfaces:
                for interface in instance.interfaces:
                    create_interface(interface)
                    create_interface_alarm_objects(interface, instance_name)
                    ptpinstances[instance_name].instance_type = \
                        PTP_INSTANCE_TYPE_PTP4L
                    ptpinstances[instance_name].timing_instance = instance
                    # Into the interface to ptp intance map, add both
                    # the instance and its base port.
                    collectd.info(f"{PLUGIN} ptp4l {instance_name} "
                                  f"interface {interface}")
                    ptp4l_instance_map[interface] = instance_name
                    base_port = get_base_port(interface)
                    if base_port:
                        # Only set base_port mapping if not already claimed
                        # by another ptp4l instance on the same NIC.
                        if base_port not in ptp4l_instance_map:
                            ptp4l_instance_map[base_port] = instance_name
                        # Track all ptp4l instances sharing same base_port
                        if base_port not in base_port_to_ptp4l_instances:
                            base_port_to_ptp4l_instances[base_port] = []
                        if instance_name not in base_port_to_ptp4l_instances[base_port]:
                            base_port_to_ptp4l_instances[base_port].append(
                                instance_name)

            # timestamping mode
            if instance.config.has_section('global'):
                obj.mode = instance.config['global'].get(
                    PLUGIN_CONF_TIMESTAMPING, None)
            if obj.mode:
                collectd.info("%s instance %s Timestamping Mode: %s" %
                              (PLUGIN, instance_name, obj.mode))
            else:
                collectd.error("%s instance %s failed to get Timestamping Mode" %
                               (PLUGIN, instance_name))


def initialize_ptp4l_state_fields(instance):
    ctrl = ptpinstances[instance]

    # Determine if there is a ts2phc instance disciplining this NIC
    base_port = get_base_port(ctrl.interface)
    collectd.info("%s initialize_ptp4l_state %s ctrl.interface=%s base_port=%s"
                  % (PLUGIN, instance, ctrl.interface, base_port))

    mapped_ts2phc_instance = ts2phc_instance_map.get(base_port, None)
    # A leader is a PRTC source if it is disciplined by a PRTC-traceable ts2phc:
    # a classic NMEA ts2phc, OR a "-s generic" ts2phc that is a dpll-mgr
    # gearshift channel (GNSS/DPLL-disciplined, e.g. the GNR-D E830). The latter
    # has a None primary_interface, so derive prtc_present from the role
    # predicate rather than from mapped_primary_interface being non-None. The
    # ts2phc_source_interfaces None value itself is left intact (it is also read
    # to resolve primary_nic elsewhere).
    if mapped_ts2phc_instance and is_prtc_traceable_leader(base_port):
        collectd.info("%s ptp4l instance %s is mapped to ts2phc instance %s"
                      % (PLUGIN, instance, mapped_ts2phc_instance))
        ctrl.prtc_present = True
        collectd.info("%s Instance %s PRTC present" % (PLUGIN, instance))
    else:
        ctrl.prtc_present = False
        collectd.info("%s Instance %s PRTC not present" % (PLUGIN, instance))

    # Determine if this instance is disciplined by ts2phc, either nmea or generic
    if base_port in ts2phc_source_interfaces.keys():
        ctrl.disciplined_by_ts2phc = True

    # Read any configured G.8275.x field values, set to default if not present
    if ctrl.timing_instance.config.has_section('global'):
        ctrl.ptp4l_clock_accuracy = \
            ctrl.timing_instance.config['global'].get(
                'clockAccuracy', G8275_CLOCK_ACCURACY_PRTC).lower()
        ctrl.ptp4l_offset_scaled_log_variance = \
            ctrl.timing_instance.config['global'].get('offsetScaledLogVariance',
                                                      G8275_OFFSET_SCALED_LOG_VARIANCE_PRTC).lower()
        ctrl.ptp4l_time_source = \
            ctrl.timing_instance.config['global'].get(
                'timeSource', G8275_TIME_SOURCE_GPS).lower()

    # Determine utcOffsetValid
    data = query_pmc(instance, 'GRANDMASTER_SETTINGS_NP', query_action='GET')
    if 'currentUtcOffsetValid' in data.keys():
        ctrl.ptp4l_current_utc_offset_valid = data['currentUtcOffsetValid']
    else:
        ctrl.ptp4l_current_utc_offset_valid = 0
    collectd.info("%s Instance %s currentUtcOffsetValid is initialized to %s"
                  % (PLUGIN, instance, str(ctrl.ptp4l_current_utc_offset_valid)))

    # Determine clockIdentity
    default_data_set = query_pmc(
        instance, 'DEFAULT_DATA_SET', query_action='GET')
    if 'clockIdentity' in default_data_set.keys():
        ctrl.ptp4l_clock_identity = default_data_set['clockIdentity']
    else:
        ctrl.ptp4l_clock_identity = None
    collectd.info("%s Instance %s clockIdentity is %s"
                  % (PLUGIN, instance, ctrl.ptp4l_clock_identity))

    # Determine currentUtcOffset
    if ctrl.timing_instance.config.has_section('global') and \
       'utc_offset' in ctrl.timing_instance.config['global'].keys():
        ctrl.ptp4l_current_utc_offset = ctrl.timing_instance.config['global']['utc_offset']
        ctrl.ptp4l_utc_offset_nanoseconds = ctrl.ptp4l_current_utc_offset * NANOSECONDS_IN_A_SECOND
        collectd.info("%s Instance %s currentUtcOffset is initialized to %s"
                      % (PLUGIN, instance, str(ctrl.ptp4l_current_utc_offset)))
    elif ctrl.prtc_present and (leapfile_offset := get_leap_seconds_offset()) is not None:
        ctrl.ptp4l_current_utc_offset = leapfile_offset
        ctrl.ptp4l_utc_offset_nanoseconds = ctrl.ptp4l_current_utc_offset * NANOSECONDS_IN_A_SECOND
        collectd.info("%s Instance %s currentUtcOffset is not specified, GrandMaster detected, "
                      "initializing to %s from leap seconds file"
                      % (PLUGIN, instance, str(leapfile_offset)))
    elif 'currentUtcOffset' in data.keys():
        # currentUtcOffset is not configured, use value from query if available
        ctrl.ptp4l_current_utc_offset = data['currentUtcOffset']
        ctrl.ptp4l_utc_offset_nanoseconds = ctrl.ptp4l_current_utc_offset * NANOSECONDS_IN_A_SECOND
        collectd.info("%s Instance %s currentUtcOffset is not specified, initializing to %s"
                      % (PLUGIN, instance, str(ctrl.ptp4l_current_utc_offset)))
    elif (leapfile_offset := get_leap_seconds_offset()) is not None:
        ctrl.ptp4l_current_utc_offset = leapfile_offset
        ctrl.ptp4l_utc_offset_nanoseconds = ctrl.ptp4l_current_utc_offset * NANOSECONDS_IN_A_SECOND
        collectd.info("%s Instance %s currentUtcOffset is not specified, initializing to %s "
                      "from leap seconds file"
                      % (PLUGIN, instance, str(leapfile_offset)))
    else:
        # currentUtcOffset not in config, query response or leap seconds file, keep default value (37)
        collectd.info("%s Instance %s currentUtcOffset not available, using default %s"
                      % (PLUGIN, instance, str(ctrl.ptp4l_current_utc_offset)))


def split_gnss_path(gnss):
    """split gnss path in nmea"""
    nmea = None
    if gnss:
        splitted_gnss = gnss.split(os.sep)
        if len(splitted_gnss) == 3:
            nmea = splitted_gnss[2]
    return nmea


def get_interface_name_from_gnss(gnss):
    interface_name = None
    nmea = split_gnss_path(gnss)
    # get gnss path with given nmea serial port name
    if nmea:
        filenames = glob(GNSS_SYSFS_PATH % ('*', nmea))
    # get the interface name from gnss path
    if len(filenames) == 1:
        splitted_path = filenames[0].split(os.sep)
        if len(splitted_path) == 8:
            interface_name = splitted_path[4]
    return interface_name


def is_microchip_gnss_module_available():
    """check if Microchip's GNSS module is available"""
    return os.path.exists(ZL3073X_SYSFS_PATH)


def read_ptp_service_options(instance_name, instance_type):
    data = None
    filepath = os.path.join(PTP_OPTIONS_PATH, 'ptpinstance',
                            f"{instance_type}-instance-{instance_name}")
    try:
        with open(filepath, 'r', encoding='utf-8') as infile:
            data = infile.read().strip('\n')
    except (FileNotFoundError, PermissionError) as err:
        collectd.info(f"{PLUGIN} {instance_name} Read service options file {filepath} failed, "
                      f"reason: {err}")
    return data


def prune_reconfigured_suffix(nmea_serialport):
    # truncate suffix .pty (gpspipe output device) if any, to get the actual device path
    return nmea_serialport.removesuffix(".pty") if nmea_serialport else None


def read_ts2phc_config():
    """read ts2phc conf files"""
    filenames = glob(PTPINSTANCE_TS2PHC_CONF_FILE_PATTERN)
    if len(filenames) == 0:
        collectd.info("%s No ts2phc conf file configured" % PLUGIN)
    else:
        # Handle one or more ts2phc instances. Multiple instances may be present for HA phc2sys
        for filename in filenames:
            instance = TimingInstance(filename)
            instance_name = instance.instance_name

            # ts2phc "-s <src>" value (None for a pure NMEA instance). Defined
            # here so the per-base_port source registration below is always safe.
            source = None

            # Get source from ts2phc command line
            service_options = read_ptp_service_options(instance_name, PTP_INSTANCE_TYPE_TS2PHC)
            if service_options:
                collectd.info(f"{PLUGIN} {instance_name} service options {service_options}")
                source = None
                matches = re.search('-s ([^\'" \t]+)', service_options)
                if matches:
                    source = matches.group(1)
                if source:
                    collectd.info(f"{PLUGIN} ts2phc {instance_name} source is {source}")
                    obj.capabilities['ts2phc_source'] = source

            primary_interface = None
            is_alarm_objects_created = False
            if instance.config.has_section('global'):
                global leap_seconds_file
                leap_seconds_file = instance.config['global'].get('leapfile', None)
                if leap_seconds_file:
                    # Validate that the leapfile is parseable at startup
                    leap_seconds_offset = get_leap_seconds_offset()
                    if leap_seconds_offset is not None:
                        collectd.info(
                            "%s ts2phc instance %s utc offset "
                            "set to %d from leapfile %s" %
                            (PLUGIN, instance_name, leap_seconds_offset, leap_seconds_file))
                    else:
                        collectd.error(
                            "%s ts2phc instance %s failed to parse "
                            "leapfile %s" %
                            (PLUGIN, instance_name, leap_seconds_file))
                else:
                    collectd.info("%s ts2phc instance %s has no leap_seconds file" %
                                  (PLUGIN, instance_name))

                # primary interface
                nmea_mask = instance.config['global'].get('ts2phc.nmea_serialport', None)
                nmea = prune_reconfigured_suffix(nmea_mask)
                if nmea:
                    interface = get_interface_name_from_gnss(nmea)
                    if interface:
                        primary_interface = interface
                        create_interface(interface)
                        create_interface_alarm_objects(interface, instance_name)
                        ptpinstances[instance_name].instance_type = \
                            PTP_INSTANCE_TYPE_TS2PHC
                        is_alarm_objects_created = True
                        ptpinstances[instance_name].timing_instance = instance
                        ts2phc_source_interfaces[interface] = interface
                        ts2phc_instance_map[interface] = instance_name
                        register_ts2phc_source(get_base_port(interface), 'nmea')
                        obj.capabilities['primary_nic'] = interface
                        obj.capabilities['ts2phc_source'] = 'nmea'

                        collectd.info(f"{PLUGIN} ts2phc instance {instance_name} "
                                      f"primary_nic {primary_interface}")
                    elif is_microchip_gnss_module_available() and os.path.exists(nmea):
                        collectd.info(f"{PLUGIN} ts2phc instance:{instance_name}"
                                      f" microchip GNSS module detected")

                        # get the 1st GNR-D interface name
                        ptp_paths = glob(PTP_SYSFS_PATH % '*')
                        if len(ptp_paths) > 0:
                            for path in ptp_paths:
                                splitted_path = path.split(os.sep)
                                if len(splitted_path) == 8:
                                    interface = splitted_path[4]
                                    if Interface(interface).get_family() == 'Granite Rapid-D':
                                        primary_interface = interface
                                        break

                        if primary_interface:
                            create_interface(primary_interface)
                            create_interface_alarm_objects(primary_interface, instance_name)
                            ptpinstances[instance_name].instance_type = \
                                PTP_INSTANCE_TYPE_TS2PHC
                            is_alarm_objects_created = True
                            ptpinstances[instance_name].timing_instance = instance
                            ts2phc_source_interfaces[primary_interface] = primary_interface
                            ts2phc_instance_map[primary_interface] = instance_name
                            register_ts2phc_source(
                                get_base_port(primary_interface), 'nmea')
                            obj.capabilities['primary_nic'] = primary_interface
                            obj.capabilities['ts2phc_source'] = 'nmea'

                            collectd.info(f"{PLUGIN} ts2phc instance {instance_name} "
                                          f"primary_nic {primary_interface}")
                        else:
                            collectd.warning(f"{PLUGIN} Create ts2phc instance failed.")
                    else:
                        collectd.warning("%s invalid nmea serial port path: %s" %
                                         (PLUGIN, nmea))

            if not is_alarm_objects_created:
                # "-s generic" may not have ts2phc.nmea_serialport, in this case,
                # ALARM_CAUSE__PROCESS still need to be tracked for ts2phc service
                create_interface_alarm_objects(
                    DUMMY_INTERFACE, instance_name, PTP_INSTANCE_TYPE_TS2PHC)
                ptpinstances[instance_name].timing_instance = instance

            # secondary interfaces
            if instance.interfaces:
                for interface in instance.interfaces:
                    create_interface(interface)
                    base_port = get_base_port(interface)
                    # if interface is different than primary's
                    if base_port is not None \
                            and base_port != primary_interface:
                        # In case of "-s generic", primary_interface is None.
                        ts2phc_source_interfaces[base_port] = primary_interface
                        ts2phc_instance_map[base_port] = instance_name
                    # Record the per-base_port source. 'nmea' when this
                    # instance has an NMEA primary (primary_interface set),
                    # else the parsed "-s <src>" value. register_ts2phc_source
                    # resolves any base_port conflict deterministically.
                    if base_port is not None:
                        register_ts2phc_source(
                            base_port,
                            'nmea' if primary_interface else source)


def read_clock_config():
    """read clock conf files"""
    filenames = glob(PTPINSTANCE_CLOCK_CONF_FILE_PATTERN)
    if len(filenames) == 0:
        collectd.info("%s No clock conf file configured" % PLUGIN)
        return

    # If there is more than one filename, log a warning.
    if len(filenames) > 1:
        collectd.warning("Pattern %s gave %s matching filenames, using the first." %
                         (PTPINSTANCE_CLOCK_CONF_FILE_PATTERN, len(filenames)))

    filename = filenames[0]
    instance = TimingInstance(filename)
    instance_name = PTP_INSTANCE_TYPE_CLOCK
    ptpinstances[instance_name] = None
    if instance.interfaces:
        for interface in instance.interfaces:
            create_interface(interface)
            create_interface_alarm_objects(interface, instance_name)
            ptpinstances[instance_name].instance_type = \
                PTP_INSTANCE_TYPE_CLOCK
            ptpinstances[instance_name].timing_instance = instance
            ptpinstances[instance_name].clock_ports[interface] = instance.config[interface]

        collectd.info("%s instance: %s ports: %s" %
                      (PLUGIN, instance_name,
                       ptpinstances[instance_name].clock_ports))
    else:
        collectd.info("%s No interfaces configured for instance %s" %
                      (PLUGIN, PTP_INSTANCE_TYPE_CLOCK))
        # When no base_port is found, it means synce is disabled.
        # Remove the ptp instance as it does not require monitoring.
        del instance
        del ptpinstances[instance_name]


#####################################################################
#
# Name       : init_func
#
# Description: The collectd initialization entrypoint for
#              this plugin
#
# Assumptions: called only once
#
# Algorithm  : check for no
#
#
#####################################################################
def init_func():
    # do nothing till config is complete.
    if obj.config_complete() is False:
        return False

    obj.hostname = obj.gethostname()
    obj.base_eid = 'host=' + obj.hostname
    obj.capabilities = {'primary_nic': None, 'ts2phc_source': None}
    ts2phc_source_by_base_port.clear()

    # initialize base ports
    for path in glob('/sys/class/net/*/device/ptp'):
        splitted_path = path.split(os.sep)
        if len(splitted_path) > 4:
            interface_name = splitted_path[4]
            create_interface(interface_name)
            # Remove SRIOV interfaces
            if interfaces.get(interface_name, None) and \
               interfaces[interface_name].get_driver() == 'iavf':
                interfaces.pop(interface_name)
                continue
            base_ports.append(interface_name)
            base_port_map[interface_name] = interface_name

    if os.path.exists(PTPINSTANCE_PATH):
        read_ptp4l_config()
        read_ts2phc_config()
        read_clock_config()
        # Initialize TimingInstance for HA phc2sys
        read_files_for_timing_instances()
        read_gnss_monitor_ptp_config()
        # After reading all above per instance configs, read instance-monitoring.conf
        # and set per instance's monitoring_parameters
        read_instance_monitoring_config()

        # Detect ptp4l instances managed by dpll-mgr
        read_dpll_mgr_config()

        # read_dpll_mgr_config() registers the dpll-mgr
        # instance into ptpinstances AFTER the first monitoring read above, so
        # its [dpll-mgr1] section (e.g. clockclass_passthrough) was skipped
        # (read_instance_monitoring_config only populates instances already
        # present). Re-read now that the dpll-mgr instance exists; the call is
        # idempotent for the instances already loaded.
        read_instance_monitoring_config()

        for key, ctrl in ptpinstances.items():
            collectd.info("%s instance: %s type: %s found" %
                          (PLUGIN, key, ctrl.instance_type))

    else:
        collectd.error("%s instance configuration directory %s not found" %
                       (PLUGIN, PTPINSTANCE_PATH))
        obj.mode = None

    for key, value in interfaces.items():
        collectd.info("%s interface %s supports timestamping modes: %s" %
                      (PLUGIN, key, value.get_ts_supported_modes()))
        collectd.info("%s interface %s base port: %s" %
                      (PLUGIN, key, get_base_port(key)))
        collectd.info("%s interface %s pci slot: %s" %
                      (PLUGIN, key, value.get_pci_slot()))
        collectd.info("%s interface %s nmea: %s" %
                      (PLUGIN, key, value.get_nmea()))
        collectd.info("%s interface %s clock-id: %s" %
                      (PLUGIN, key, value.get_switch_id()))
        collectd.info("%s interface %s family: %s" %
                      (PLUGIN, key, value.get_family()))

    for key, ctrl in ptpinstances.items():
        collectd.info("%s instance:%s type:%s found" %
                      (PLUGIN, key, ctrl.instance_type))

    # print initial CGU state per clock id
    cgu_handler.read_cgu()
    cgu_dict = cgu_handler.cgu_output_to_dict()
    for clock_id, info in cgu_dict.items():
        collectd.debug("%s clock_id: %s cgu info: %s" % (PLUGIN, clock_id, info))

    # remove '# to dump alarm object data
    # print_alarm_objects()

    for instance in ptpinstances:
        if ptpinstances[instance].instance_type == PTP_INSTANCE_TYPE_PTP4L:
            initialize_ptp4l_state_fields(instance)

    # Set the ordered_instances dict to allow the read_func to process
    # the instances in the order of ts2phc, clock, ptp4l, other
    _set_instance_order()

    if tsc.nodetype == 'controller':
        obj.controller = True

    obj.virtual = obj.is_virtual()

    obj.init_completed()
    return 0


def _set_instance_order():
    """Order the ptp instances to allow the read_fun to check ts2phc->clock->ptp4l->other"""
    checked_types = [PTP_INSTANCE_TYPE_TS2PHC, PTP_INSTANCE_TYPE_CLOCK, PTP_INSTANCE_TYPE_PTP4L]

    def add_instances_by_type(instance_type):
        # Use map and filter to order instances by type
        for instance, ctrl in \
                filter(lambda item: item[1].instance_type == instance_type, ptpinstances.items()):
            ordered_instances[instance] = ctrl
    for t in checked_types:
        add_instances_by_type(t)

    # Add any remaining types not in checked_types
    for instance, ctrl in \
            filter(lambda item: item[1].instance_type not in checked_types, ptpinstances.items()):
        ordered_instances[instance] = ctrl

    collectd.info(
        f"{PLUGIN} Ordered instances: {list(ordered_instances.keys())}")


def handle_ptp4l_g8275_fields(instance):
    """set the required parameters for g8275 conformance"""
    collectd.debug(f"{PLUGIN} handle_ptp4l_g8275_fields: {instance}")
    ctrl = ptpinstances[instance]
    previous_grandmaster_identity = ctrl.ptp4l_grandmaster_identity

    if ctrl.timing_instance.config.has_section('global') \
            and 'dataset_comparison' not in ctrl.timing_instance.config['global'].keys():
        collectd.info(
            "%s G.8275.x profile is not enabled for instance %s" % (PLUGIN, instance))
        return

    data_grandmaster_settings = query_pmc(
        instance, 'GRANDMASTER_SETTINGS_NP', query_action='GET')

    time_properties_data = query_pmc(
        instance, 'TIME_PROPERTIES_DATA_SET', query_action='GET')
    if 'timeTraceable' in time_properties_data.keys():
        ctrl.ptp4l_time_traceable = time_properties_data['timeTraceable']
    if 'frequencyTraceable' in time_properties_data.keys():
        ctrl.ptp4l_frequency_traceable = time_properties_data['frequencyTraceable']

    parent_data_set = query_pmc(
        instance, 'PARENT_DATA_SET', query_action='GET')
    if 'grandmasterIdentity' in parent_data_set.keys():
        ctrl.ptp4l_grandmaster_identity = parent_data_set['grandmasterIdentity']

    default_data_set = query_pmc(
        instance, 'DEFAULT_DATA_SET', query_action='GET')
    number_ports = default_data_set.get('numberPorts', '0')
    if ctrl.ptp4l_clock_identity is None:
        if 'clockIdentity' in default_data_set.keys():
            ctrl.ptp4l_clock_identity = default_data_set['clockIdentity']

    if 'gm.ClockClass' in parent_data_set.keys():
        ctrl.ptp4l_clock_class = parent_data_set['gm.ClockClass']

    # Two-writer composition: if check_clock_class() relayed a
    # backhaul GM dataset this poll (cc6/extended passthrough), it already wrote
    # the self-consistent {clockClass, clockAccuracy, offsetScaledLogVariance}
    # triple. Do NOT overwrite accuracy/OSLV from the local prc_state bucket
    # here -- that is what produced the malformed pair (relayed cc6/140 beside a
    # local 0xfe/0xffff). Keep the relayed values; only timeSource tracks the
    # relayed-GM semantics.
    # Reference switch hold: check_clock_class() kept the current
    # clockClass while the DPLL locks another live time reference. Keep
    # the rest of the announce dataset as advertised too; applying the local
    # HOLDOVER bucket here would pair the held class with 0xfe/0xffff/0xa0.
    if getattr(ctrl, 'ptp4l_reselect_hold', False) is True:
        collectd.info("%s %s DPLL reference switch: holding announce fields"
                      % (PLUGIN, instance))
        return

    relayed_triple = ctrl.ptp4l_relayed_triple
    if relayed_triple is not None:
        ctrl.ptp4l_announce_settings['clockAccuracy'] = \
            relayed_triple['clockAccuracy']
        ctrl.ptp4l_announce_settings['offsetScaledLogVariance'] = \
            relayed_triple['offsetScaledLogVariance']
        # Relay the backhaul's timeSource (what the receiver actually got), not
        # the node-local ptp4l_time_source. A backhaul-sourced leader holding
        # over on the backhaul must not advertise 0x20/GPS as its time
        # source. Fall back to the local value only if the relay dict lacks
        # the field (older collectd state).
        ctrl.ptp4l_announce_settings['timeSource'] = \
            relayed_triple.get('timeSource', ctrl.ptp4l_time_source)
    elif ctrl.ptp4l_prc_state in [CLOCK_STATE_LOCKED,
                                  CLOCK_STATE_LOCKED_HO_ACQ]:
        # PRC is locked
        # Use the values configured by initialize_ptp4l_state_fields()
        ctrl.ptp4l_announce_settings['clockAccuracy'] = ctrl.ptp4l_clock_accuracy
        ctrl.ptp4l_announce_settings['offsetScaledLogVariance'] = \
            ctrl.ptp4l_offset_scaled_log_variance
        ctrl.ptp4l_announce_settings['timeSource'] = ctrl.ptp4l_time_source

    elif ctrl.ptp4l_prc_state == CLOCK_STATE_HOLDOVER:
        # PRC is holdover
        ctrl.ptp4l_announce_settings['clockAccuracy'] =  \
            G8275_PRC_HOLDOVER[ctrl.ptp4l_prtc_type]['clockAccuracy']
        ctrl.ptp4l_announce_settings['offsetScaledLogVariance'] = \
            G8275_PRC_HOLDOVER[ctrl.ptp4l_prtc_type]['offsetScaledLogVariance']
        ctrl.ptp4l_announce_settings['timeSource'] = \
            G8275_PRC_HOLDOVER[ctrl.ptp4l_prtc_type]['timeSource']

    elif ctrl.ptp4l_prc_state in [CLOCK_STATE_INVALID,
                                  CLOCK_STATE_UNLOCKED]:
        # PRC is freerun
        ctrl.ptp4l_announce_settings['clockAccuracy'] =  \
            G8275_PRC_FREERUN[ctrl.ptp4l_prtc_type]['clockAccuracy']
        ctrl.ptp4l_announce_settings['offsetScaledLogVariance'] = \
            G8275_PRC_FREERUN[ctrl.ptp4l_prtc_type]['offsetScaledLogVariance']
        ctrl.ptp4l_announce_settings['timeSource'] = \
            G8275_PRC_FREERUN[ctrl.ptp4l_prtc_type]['timeSource']

    if previous_grandmaster_identity != ctrl.ptp4l_grandmaster_identity:
        # GM for this node just changed
        if ctrl.ptp4l_grandmaster_identity == ctrl.ptp4l_clock_identity:
            # We became a GM
            collectd.info("%s Local clock is GM for instance %s: %s"
                          % (PLUGIN, instance, ctrl.ptp4l_grandmaster_identity))
        else:
            # Fields will be set according to new GM announcements
            collectd.info("%s New GM selected for instance %s: %s"
                          % (PLUGIN, instance, ctrl.ptp4l_grandmaster_identity))

    # Do following clock-class overwrite (with holdover logic) when the PTP port is not
    # disciplined by ts2phc (neither nmea nor generic), and disciplined by ptp-source
    # (consider all portState could be master sometimes).
    # This follows T-BC or T-TSC clockclass rules on failed scenarios.
    # Not Done: T-TSC (slave-only/slave ports without any master ports).
    new_clock_class = None
    new_time_traceable = None
    new_freq_traceable = None
    if ctrl.disciplined_by_ts2phc is False:
        # port_locked: slave port exists, or rely on gm identity vs clock identity
        port_locked = ctrl.ptp4l_grandmaster_identity != ctrl.ptp4l_clock_identity
        previous_ptp4l_ptp_source_state = ctrl.ptp4l_ptp_source_state
        # Never port locked earlier (from startup), state stays unlocked
        state = CLOCK_STATE_UNLOCKED
        if port_locked:
            state = CLOCK_STATE_LOCKED
        elif (previous_ptp4l_ptp_source_state in [
            CLOCK_STATE_LOCKED,
            CLOCK_STATE_HOLDOVER,
            CLOCK_STATE_HOLDOVER_EXPIRED]
        ):
            state = CLOCK_STATE_HOLDOVER

        if state == CLOCK_STATE_LOCKED:
            # When PTP4l is no longer slave, local GM (GRANDMASTER_SETTINGS_NP)
            # reflected on PARENT_DATA_SET and TIME_PROPERTIES_DATA_SET.
            #
            # When PTP4l becomes slave (port-locked), upstream GM settings
            # reflected on PARENT_DATA_SET and TIME_PROPERTIES_DATA_SET.
            # Do NOT overwrite GRANDMASTER_SETTINGS_NP when locked to upstream GM
            # The upstream GM's announce messages will set the correct values

            # reset holdover_timestamp
            ctrl.holdover_timestamp[ctrl.interface] = None
        elif state == CLOCK_STATE_UNLOCKED:
            new_clock_class = CLOCK_CLASS_248
            new_time_traceable = '0'
            new_freq_traceable = '0'
        elif state == CLOCK_STATE_HOLDOVER:
            # PTP4l port not locked to remote GM, and transitioned from locked/holdover to
            # holdover
            # Check local holdover state - T-BC maintains its own holdover timer
            #
            # If there is no entry for the current interface,
            # create it and initialize
            if (
                ctrl.interface not in ctrl.holdover_timestamp or
                not ctrl.holdover_timestamp[ctrl.interface]
            ):
                ctrl.holdover_timestamp[ctrl.interface] = timeutils.utcnow()
                collectd.info(f"{PLUGIN} Holdover timestamp for {instance} PHC {ctrl.interface}: "
                              f"{ctrl.holdover_timestamp[ctrl.interface]}")

            # Check if this T-BC is within or out of holdover spec
            delta = timeutils.delta_seconds(
                ctrl.holdover_timestamp[ctrl.interface],
                timeutils.utcnow(),
            )
            if delta <= ctrl.monitoring_parameters['holdover_seconds']:
                # T-BC in holdover, within holdover specification per G.8275.1/2
                new_clock_class = CLOCK_CLASS_135
                new_time_traceable = '1'
            else:
                state = CLOCK_STATE_HOLDOVER_EXPIRED
                # T-BC in holdover, out of holdover specification per G.8275.1/2
                new_clock_class = CLOCK_CLASS_165
                new_time_traceable = '0'

        ctrl.ptp4l_ptp_source_state = state
        if new_clock_class is not None:
            ctrl.ptp4l_announce_settings['clockClass'] = new_clock_class
            ctrl.ptp4l_clock_class = new_clock_class
        if new_time_traceable is not None:
            ctrl.ptp4l_announce_settings['timeTraceable'] = new_time_traceable
            ctrl.ptp4l_time_traceable = new_time_traceable
        if new_freq_traceable is not None:
            ctrl.ptp4l_announce_settings['frequencyTraceable'] = new_freq_traceable
            ctrl.ptp4l_frequency_traceable = new_freq_traceable

    if ctrl.prtc_present and (leap_seconds_offset := get_leap_seconds_offset()) is not None:
        # Check if the offset from the leapfile differs from current
        if ctrl.ptp4l_current_utc_offset != leap_seconds_offset:
            collectd.info(
                "%s Instance %s currentUtcOffset updated from %d to %d "
                "from leap seconds file" %
                (PLUGIN, instance, ctrl.ptp4l_current_utc_offset,
                 leap_seconds_offset))
            ctrl.ptp4l_current_utc_offset = leap_seconds_offset
            ctrl.ptp4l_utc_offset_nanoseconds = leap_seconds_offset * NANOSECONDS_IN_A_SECOND
            ctrl.ptp4l_announce_settings['currentUtcOffset'] = leap_seconds_offset
            ctrl.ptp4l_announce_settings['currentUtcOffsetValid'] = 1

        # Leap second flag management for T-GM mode
        # NOTE: This function is only called for non-derived instances
        # (derived instances go through process_ptp4l_derived instead).
        # Only apply when disciplined by ts2phc (T-GM) and DPLL is locked or holdover
        if ctrl.disciplined_by_ts2phc \
                and is_prtc_traceable_leader(get_base_port(ctrl.interface)) and \
                ctrl.ptp4l_prc_state in [
                CLOCK_STATE_LOCKED, CLOCK_STATE_LOCKED_HO_ACQ, CLOCK_STATE_HOLDOVER]:
            leap_result = get_leap_flags_for_gm(ctrl)
            if leap_result is not None:
                new_leap61 = leap_result['leap61']
                new_leap59 = leap_result['leap59']
                if (ctrl.ptp4l_announce_settings.get('leap61') != new_leap61 or
                        ctrl.ptp4l_announce_settings.get('leap59') != new_leap59):
                    collectd.info("%s instance %s leap flags changed: "
                                  "leap61=%d leap59=%d" %
                                  (PLUGIN, instance, new_leap61, new_leap59))
                ctrl.ptp4l_announce_settings['leap61'] = new_leap61
                ctrl.ptp4l_announce_settings['leap59'] = new_leap59
            else:
                # No leap event, file expired, or file missing — clear flags (safe default)
                if (ctrl.ptp4l_announce_settings.get('leap61', 0) != 0 or
                        ctrl.ptp4l_announce_settings.get('leap59', 0) != 0):
                    collectd.info("%s instance %s no leap event, clearing flags" %
                                  (PLUGIN, instance))
                ctrl.ptp4l_announce_settings['leap61'] = 0
                ctrl.ptp4l_announce_settings['leap59'] = 0
        elif not ctrl.disciplined_by_ts2phc:
            # Non-T-GM: don't touch leap flags (they come from upstream)
            pass
        else:
            # T-GM but DPLL not locked/holdover — clear flags for safety
            if (ctrl.ptp4l_announce_settings.get('leap61', 0) != 0 or
                    ctrl.ptp4l_announce_settings.get('leap59', 0) != 0):
                collectd.info("%s instance %s DPLL not locked/holdover "
                              "(state=%s), clearing leap flags" %
                              (PLUGIN, instance, str(ctrl.ptp4l_prc_state)))
            ctrl.ptp4l_announce_settings['leap61'] = 0
            ctrl.ptp4l_announce_settings['leap59'] = 0

    gm_settings_to_write = OrderedDict(data_grandmaster_settings)
    gm_settings_to_write.update(ctrl.ptp4l_announce_settings)
    if data_grandmaster_settings != gm_settings_to_write:
        collectd.info("%s Updating announce fields for instance %s" %
                      (PLUGIN, instance))
        write_ptp4l_gm_fields(instance, gm_settings_to_write)


def write_ptp4l_gm_fields(instance, gm_fields_dict):
    """update the pmc GRANDMASTER_SETTINGS_NP values"""
    ctrl = ptpinstances[instance]

    # Skip GM write for instances managed by dpll-mgr
    if ctrl.is_managed_by_dpll_mgr:
        collectd.info("%s %s managed by dpll-mgr,"
                      " skipping GM write" % (PLUGIN, instance))
        return

    collectd.debug(f"{PLUGIN} write_ptp4l_gm_fields: {instance}")
    conf_file = (PTPINSTANCE_PATH + ctrl.instance_type +
                 '-' + instance + '.conf')
    parameters = ' '.join("{} {}".format(*i) for i in gm_fields_dict.items())
    cmd = 'SET GRANDMASTER_SETTINGS_NP ' + parameters
    collectd.debug("%s cmd=%s" % (PLUGIN, cmd))
    try:
        data = subprocess.check_output(
            [PLUGIN_STATUS_QUERY_EXEC, '-f', conf_file, '-u', '-b', '0', cmd]).decode()
    except subprocess.CalledProcessError as exc:
        collectd.error(
            "%s Failed to write GM settings for instance %s: %s" % (PLUGIN, instance, exc))
    collectd.info("%s instance: %s wrote gm settings %s" %
                  (PLUGIN, instance, gm_fields_dict))


def get_netlink_dpll_status(interface_name, type):
    """Get current DPLL status"""

    pin = None
    device = None
    clock_id = None
    status = CLOCK_STATE_INVALID
    interface = interfaces.get(interface_name, None)
    if interface:
        # Granit Rapid-D and Connorsville interfaces don´t have
        # embedded DPLL circuitry, but they can synchronize to
        # an external DPLL in the system.
        #
        # For all other interfaces, retrieve their switch id, used
        # as clock identifier in DPLL status reports.
        clock_id = interface.get_switch_id()

        # Retrieve the current DPLL state, filtered by clock id and
        # type (EEC, PPS).
        device, pin = \
            cgu_handler.cgu_get_current_device_state(clock_id, type)

    if device:
        status = device.lock_status
        if status in [CLOCK_STATE_LOCKED and
                      CLOCK_STATE_LOCKED_HO_ACQ]:
            collectd.debug(f"{PLUGIN} DPLL device {interface_name} clock id {clock_id} "
                           f"type {type.value} status {status.value} current source %s"
                           % (pin.pin_board_label if pin else "undefined"))
        else:
            collectd.info(f"{PLUGIN} DPLL device {interface_name} clock_id {clock_id} "
                          f"type {type.value} status {status.value} "
                          f"lock status error {device.lock_status_error.value}")
    else:
        collectd.info(f"{PLUGIN} DPLL device clock id {clock_id} and "
                      f"type {type.value} not found!")

    return status, pin


def get_netlink_pin_status(interface_name, pin_name):
    pins = []
    interface = interfaces.get(interface_name, None)
    if interface:
        clock_id = interface.get_switch_id()
        pins = cgu_handler.search_pins(clock_id, pin_name)
    return pins[0] if len(pins) > 0 else None


@lru_cache()
def _get_proc_cmdline(instance, pidfile_path):
    pidfile = pidfile_path + "phc2sys-" + instance + ".pid"
    with open(pidfile, 'r') as f:
        pid = f.readline().strip()
    # Get command line params
    cmdline_file = "/proc/" + pid + "/cmdline"
    with open(cmdline_file, 'r') as f:
        cmdline_args = f.readline().strip()
    cmdline_args = cmdline_args.split("\x00")

    return cmdline_args


def _get_phc2sys_command_line_option(instance, pidfile_path, flag):
    try:
        cmdline_args = _get_proc_cmdline(instance, pidfile_path)
    except OSError as ex:
        collectd.debug("%s Cannot get cmdline for instance %s. %s" %
                       (PLUGIN, instance, ex))
        return None
    if cmdline_args is None:
        return None

    # The option value will be at the index after the flag
    try:
        index = cmdline_args.index(flag)
    except ValueError as ex:
        collectd.debug("%s Flag not found in cmdline args. %s" % (PLUGIN, ex))
        return None
    value = cmdline_args[index + 1]
    collectd.debug("%s %s value is %s" % (PLUGIN, flag, value))
    return value


def check_phc2sys_offset():
    """check if phc2sys offset is set"""
    collectd.debug(f"{PLUGIN} check_phc2sys_offset")
    phc2sysinstances = set()
    filenames = glob(PTPINSTANCE_PHC2SYS_CONF_FILE_PATTERN)
    if len(filenames) == 0:
        collectd.info("%s No phc2sys conf file configured" % PLUGIN)
        return
    else:
        for filename in filenames:
            pattern = PTP_INSTANCE_TYPE_PHC2SYS + '-(.*?)' + '.conf'
            instance = re.search(pattern, filename).group(1)
            phc2sysinstances.add(instance)

    pidfile_path = '/var/run/'
    offset = None
    # Verify that a phc2sys instance is disciplining the system clock.
    # If -c flag is absent or -c is CLOCK_REALTIME (default) we can assume the
    # system clock is being disciplined
    found_disciplined = 0
    for phc2sysinstance in phc2sysinstances:
        slave_clock = _get_phc2sys_command_line_option(
            phc2sysinstance, pidfile_path, '-c')
        if slave_clock is None or slave_clock == 'CLOCK_REALTIME':
            offset = _get_phc2sys_command_line_option(
                phc2sysinstance, pidfile_path, '-O')
            if offset is not None:
                offset = abs(int(offset)) * NANOSECONDS_IN_A_SECOND
            found_disciplined += 1
    if found_disciplined > 1:
        collectd.error(
            "%s Found more then one phc2sys instance disciplining the clock" % PLUGIN)
    return offset


# The file is read once during read_ts2phc_config(). If an operator deploys a new leapfile
# before a scheduled leap second, the entry is correctly ignored (future timestamp). 
# Once the leap second occurs and the timestamp becomes valid, collectd still holds
# the old value, so a patch with a new leapfile needs to perform a service restart.


def parse_leapfile(filepath):
    """Parse a leap-seconds.list file into structured data.

    The leap-seconds.list file contains:
      - Comment lines starting with '#'
      - A special '#@' line with the file expiration NTP timestamp
      - Data lines: <NTP_timestamp> <TAI-UTC_offset> [# comment]

    Each data line indicates that at the given NTP timestamp, the TAI-UTC
    offset changes to the given value.

    Uses mtime-based caching to avoid redundant file I/O — the file only
    changes on package update (once every 6 months at most).

    Returns:
        tuple: (expiration_ntp, entries) where entries is a sorted list of
               (ntp_timestamp, tai_utc_offset) tuples.
        Returns (None, None) on error.
    """
    global _leapfile_cache

    try:
        mtime = os.path.getmtime(filepath)
    except OSError:
        return None, None

    if (filepath == _leapfile_cache['filepath'] and
            mtime == _leapfile_cache['mtime']):
        return _leapfile_cache['result']

    expiration_ntp = None
    entries = []

    try:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if line.startswith('#@'):
                    parts = line.split()
                    if len(parts) >= 2:
                        try:
                            expiration_ntp = int(parts[1])
                        except ValueError:
                            pass
                    continue
                if line.startswith('#'):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        entries.append((int(parts[0]), int(parts[1])))
                    except ValueError:
                        continue
    except (IOError, OSError) as e:
        collectd.error("%s failed to read leap seconds file %s (%s)" %
                       (PLUGIN, filepath, str(e)))
        return None, None

    if not entries:
        collectd.error("%s leap seconds file %s has no valid entries" %
                       (PLUGIN, filepath))
        return None, None

    entries.sort(key=lambda x: x[0])

    _leapfile_cache = {'filepath': filepath, 'mtime': mtime,
                       'result': (expiration_ntp, entries)}
    return expiration_ntp, entries


def _find_relevant_leap_event(entries, now_ntp):
    """Find a relevant leap event relative to the current time.

    Looks for the next future leap event or a recent past event still
    within the post-leap observation window.

    A leap event is relevant if:
      - It is in the future (upcoming leap second), or
      - It occurred recently (within 2 * LEAP_AFTER_EVENT seconds) so that
        both during_leap and post_leap states can be properly detected
        and logged by get_leapfile_state().

    The wider window (2x) ensures that after the 6-hour flag-active period,
    get_leapfile_state() can still reach the 'post_leap' branch for one
    observation cycle before the event becomes fully irrelevant.

    Returns a dict with event details, or None.
    """

    # Look for first future event
    for i, (timestamp, offset) in enumerate(entries):
        if timestamp > now_ntp:
            offset_before = entries[i - 1][1] if i > 0 else (offset - 1)
            return {
                'ntp_timestamp': timestamp,
                'offset_after': offset,
                'offset_before': offset_before,
                'is_positive': offset > offset_before,
            }

    # No future event — check if most recent is within post-leap
    # observation window (2 * LEAP_AFTER_EVENT covers both the 6h
    # flag-active period and the subsequent post_leap transition)
    if len(entries) >= 2:
        last_ts, last_offset = entries[-1]
        if last_ts <= now_ntp and (now_ntp - last_ts) <= 2 * LEAP_AFTER_EVENT:
            offset_before = entries[-2][1]
            return {
                'ntp_timestamp': last_ts,
                'offset_after': last_offset,
                'offset_before': offset_before,
                'is_positive': last_offset > offset_before,
            }

    return None


def get_leapfile_state(filepath):
    """Interpret the leap-seconds file relative to current time.

    Single entry point that reads and evaluates the leapfile in one pass.
    Computes the settled TAI-UTC offset and leap flag state.

    The current_offset returned is the "settled" offset — only entries
    whose timestamp is at least LEAP_AFTER_EVENT seconds in the past
    are considered valid. This ensures the new offset is not adopted
    until the post-leap window (6 hours) has fully elapsed.

    Per IEEE 1588 / ITU-T G.8275.1:
    - leap61 or leap59 must be set at least 12 hours before the leap second
    - The flag must be cleared at least 6 hours after the leap second
    - currentUtcOffset must be updated only after the 6-hour window

    Returns a dict:
        'current_offset': int — the settled TAI-UTC offset
        'leap61': 0 or 1
        'leap59': 0 or 1
        'state': 'no_leap' | 'pre_leap' | 'during_leap' | 'post_leap'
        'offset_after': int — offset that becomes valid after post-leap window
                        (None if no relevant leap event)

    Returns None if the file is missing, expired, or unparseable.
    """
    expiration_ntp, entries = parse_leapfile(filepath)
    if entries is None:
        return None

    now_ntp = int(time.time()) + NTP_EPOCH_OFFSET

    # Check expiration
    if expiration_ntp is not None and now_ntp > expiration_ntp:
        collectd.warning("%s leap-seconds file %s has expired, "
                         "leap flags will not be set" % (PLUGIN, filepath))
        return None

    # Determine the settled offset: only entries that are at least
    # LEAP_AFTER_EVENT seconds in the past are considered valid.
    # This ensures we don't adopt a new offset until 6 hours after
    # the leap event.
    current_offset = None
    for timestamp, offset in entries:
        if timestamp <= now_ntp - LEAP_AFTER_EVENT:
            current_offset = offset

    if current_offset is None:
        # No entry has settled yet — shouldn't happen with real files
        # since the first entry is from 1972, but handle gracefully
        collectd.warning("%s no settled offset in leap-seconds file %s" %
                         (PLUGIN, filepath))
        return None

    # Find the relevant leap event (future or recent past)
    leap_event = _find_relevant_leap_event(entries, now_ntp)

    result = {
        'current_offset': current_offset,
        'leap61': 0,
        'leap59': 0,
        'state': 'no_leap',
        'offset_after': None,
    }

    if leap_event is None:
        return result

    result['offset_after'] = leap_event['offset_after']
    time_to_event = leap_event['ntp_timestamp'] - now_ntp

    if time_to_event > LEAP_BEFORE_EVENT:
        # Too early — no flags needed yet
        result['state'] = 'no_leap'
    elif time_to_event > 0:
        # Within 12 hours before the event — set the flag
        result['state'] = 'pre_leap'
        if leap_event['is_positive']:
            result['leap61'] = 1
        else:
            result['leap59'] = 1
    elif -time_to_event <= LEAP_AFTER_EVENT:
        # Within 6 hours after the event — flags still set,
        # old offset still valid (current_offset reflects this)
        result['state'] = 'during_leap'
        if leap_event['is_positive']:
            result['leap61'] = 1
        else:
            result['leap59'] = 1
    else:
        # Past the 6-hour window — flags cleared, new offset now valid
        # (current_offset already reflects this due to the settled filter)
        result['state'] = 'post_leap'

    collectd.debug(
        "%s get_leapfile_state: filepath=%s state=%s current_offset=%s "
        "leap61=%d leap59=%d offset_after=%s" %
        (PLUGIN, filepath, result['state'], result['current_offset'],
         result['leap61'], result['leap59'], result['offset_after']))

    return result


def get_leap_seconds_offset():
    """Return the current settled TAI-UTC offset from the leap-seconds file.

    The returned offset respects the LEAP_AFTER_EVENT window — a new offset
    from a leap event is not returned until 6 hours after the event.

    Returns:
        int or None: The current leap seconds offset, or None if unavailable.
    """
    if leap_seconds_file is None:
        return None

    state = get_leapfile_state(leap_seconds_file)
    if state is None:
        return None

    return state['current_offset']


def get_leap_flags_for_gm(ctrl):
    """Evaluate leap flags for T-GM mode, with state-transition logging.

    Re-reads the leap-seconds file on each call to handle:
    - File updates without service restart
    - Service restart during a leap window (re-evaluates from current time)

    Returns the leapfile state dict from get_leapfile_state(), or None
    if not applicable.
    """
    if leap_seconds_file is None:
        return None

    result = get_leapfile_state(leap_seconds_file)
    if result is None:
        return None

    # Log state transitions (per-instance tracking via ctrl)
    current_state = result['state']
    previous_state = getattr(ctrl, '_previous_leap_state', None)
    if previous_state != current_state:
        if current_state == 'pre_leap':
            flag_name = 'leap61' if result['leap61'] else 'leap59'
            collectd.info("%s Leap second flag %s SET" %
                          (PLUGIN, flag_name))
        elif current_state == 'during_leap':
            flag_name = 'leap61' if result['leap61'] else 'leap59'
            collectd.info("%s Leap second occurred, flag %s still set" %
                          (PLUGIN, flag_name))
        elif current_state == 'post_leap':
            collectd.info("%s Leap second flags CLEARED, "
                          "currentUtcOffset updated to %s" %
                          (PLUGIN, result['offset_after']))
        elif current_state == 'no_leap' and previous_state is not None:
            collectd.info("%s Leap second event window ended, "
                          "normal operation" % PLUGIN)
        ctrl._previous_leap_state = current_state

    return result


def set_utc_offset(instance):
    """Determine the currentUtcOffset value from either the configured value or via the pmc.

    set_utc_offset() should run on each iteration.
    It is possible for the value to be updated by an upstream node at any time.
    """

    collectd.debug("%s Setting UTC offset for instance %s" %
                   (PLUGIN, instance))
    ctrl = ptpinstances[instance]
    conf_file = (PTPINSTANCE_PATH + ctrl.instance_type +
                 '-' + instance + '.conf')

    utc_offset = ctrl.ptp4l_current_utc_offset
    utc_offset_valid = False

    cmd = None
    #
    # sudo /usr/sbin/pmc -u -b 0 'GET TIME_PROPERTIES_DATA_SET'
    #

    # If HA is enabled, use the uds_address of the active source
    ha_enabled = "0"
    if ctrl.timing_instance.config.has_section('global'):
        ha_enabled = ctrl.timing_instance.config["global"].get("ha_enabled", "0")
    if ha_enabled == "1":
        # uds_address of active source, already set to ctrl.interface
        uds_address = ctrl.timing_instance.config[ctrl.interface].get("ha_uds_address", None)
        if not uds_address:
            collectd.error("%s %s: ha_uds_address not found in config" %
                           (PLUGIN, instance))
            return
        domain_number = ctrl.timing_instance.config["global"].get("domainNumber", "0")
        cmd = [PLUGIN_STATUS_QUERY_EXEC, '-s', uds_address, '-d', domain_number, '-u', '-b', '0',
               'GET TIME_PROPERTIES_DATA_SET']
    else:
        if ctrl.timing_instance.config.has_section('global') \
                and 'domainNumber' in ctrl.timing_instance.config['global'].keys() \
                and 'uds_address' in ctrl.timing_instance.config['global'].keys():

            cmd = [PLUGIN_STATUS_QUERY_EXEC, '-f', conf_file, '-u', '-b', '0',
                   'GET TIME_PROPERTIES_DATA_SET']

    if cmd:
        data = subprocess.check_output(cmd).decode()
        for line in data.split('\n'):
            if 'currentUtcOffset ' in line:
                utc_offset = line.split()[1]
            if 'currentUtcOffsetValid ' in line:
                utc_offset_valid = bool(int(line.split()[1]))
        if not utc_offset_valid:
            if (leapfile_offset := get_leap_seconds_offset()) is not None \
                    and int(utc_offset) != leapfile_offset:
                if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
                    collectd.warning("%s Instance %s currentUtcOffset updated from %s to %s "
                                     "from leapfile (currentUtcOffsetValid is %s)" %
                                     (PLUGIN, instance, utc_offset, leapfile_offset,
                                      utc_offset_valid))
                utc_offset = leapfile_offset
            else:
                utc_offset = ctrl.ptp4l_current_utc_offset
                if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
                    collectd.warning("%s currentUtcOffsetValid is %s, "
                                     "using the default currentUtcOffset %s" % 
                                     (PLUGIN, utc_offset_valid, utc_offset))
            ctrl.log_throttle_count += 1

    if ctrl.ptp4l_current_utc_offset != int(utc_offset):
        ctrl.ptp4l_current_utc_offset = int(utc_offset)
        ctrl.ptp4l_utc_offset_nanoseconds = abs(int(utc_offset)) * NANOSECONDS_IN_A_SECOND
        collectd.info("%s Instance %s utcOffset updated to %s" %
                      (PLUGIN, instance, utc_offset))


def check_gnss_alarm(instance, alarm_object, interface, state):
    """check for GNSS alarm"""
    collectd.debug(f"{PLUGIN} check_gnss_alarm: {instance} {interface} {state}")
    ctrl = ptpinstances[instance]
    base_port = get_base_port(interface)
    primary_nic = ts2phc_source_interfaces.get(base_port, None)

    severity = fm_constants.FM_ALARM_SEVERITY_CLEAR
    # Whether this holdover is the SyncE-only frequency kind. Set in the
    # HOLDOVER branch below; initialized here so it is always defined at the
    # raise_alarm() call regardless of which severity branch runs.
    synce_freq_holdover = False
    if not state or state in [CLOCK_STATE_INVALID,
                              CLOCK_STATE_UNLOCKED]:
        severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
        # Reset locked_timestamp
        ctrl.locked_timestamp[interface] = None
    elif state == CLOCK_STATE_HOLDOVER:
        severity = fm_constants.FM_ALARM_SEVERITY_MINOR

        # A SyncE-only frequency holdover is not a flapping/unstable transition:
        # get_dpll_state() reinterpreted a hardware-LOCKED (to a SyncE pin, no
        # GNSS/phase reference) as HOLDOVER. The node remains traceable to a
        # Category-1 physical-layer frequency source, so the alarm state must
        # stay HOLDOVER to align with the clockClass plane (clockClass 7 -> 140)
        # rather than being downgraded to holdover-unstable(freerun). Evaluate
        # the predicate once here and reuse it below.
        synce_freq_holdover = _is_synce_only_frequency_holdover(primary_nic)

        if interface != primary_nic:
            holdover_ts = ctrl.holdover_timestamp.get(primary_nic, None)
            if holdover_ts:
                # We were already in holdover because of the primary nic
                # Copy the timestamp to secondary nic
                ctrl.holdover_timestamp[interface] = holdover_ts

            locked_ts = ctrl.locked_timestamp.get(primary_nic, None)
            if locked_ts:
                # We were already in locked because of the primary nic
                # Copy the timestamp to secondary nic
                ctrl.locked_timestamp[interface] = locked_ts

        # It should be locked at least for "locked_to_holdover_threshold_seconds" time
        # before transitioning state from locked to holdover. Otherwise, change
        # state from locked to holdover-unstable (instead of holdover).
        locked_timestamp = ctrl.locked_timestamp.get(interface, None)
        if locked_timestamp:
            # state transition: locked to holdover happened.
            delta = timeutils.delta_seconds(locked_timestamp,
                                            timeutils.utcnow())
            if (delta < ctrl.monitoring_parameters['locked_to_holdover_threshold_seconds']
                    and not synce_freq_holdover):
                # Overwrite state to holdover-unstable and severity to major.
                # Skipped for a SyncE-only frequency holdover: the DPLL was
                # hardware-locked to a SyncE pin (not flapping), so it stays a
                # valid HOLDOVER aligned with the clockClass plane.
                state = CLOCK_STATE_HOLDOVER_UNSTABLE
                severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
                collectd.info(
                    f"{PLUGIN} PTP instance {instance} interface {interface}'s state "
                    f"{CLOCK_STATE_HOLDOVER} overwritten to {state} as it has not been locked long "
                    f"enough: {delta} < "
                    f"{ctrl.monitoring_parameters['locked_to_holdover_threshold_seconds']}"
                )
        else:
            # state transition: invalid/unlocked/holdover to holdover happened.
            holdover_timestamp = ctrl.holdover_timestamp.get(interface, None)
            if holdover_timestamp:
                # state transition: holdover to holdover happened.
                # Overwrite holdover -> holdover-expired, in case it crosses threshold
                delta = timeutils.delta_seconds(holdover_timestamp,
                                                timeutils.utcnow())
                # already in holdover over the holdover threshold, treat as holdover-expired
                if delta > ctrl.monitoring_parameters['holdover_seconds']:
                    # overwrite state and severity, treat as holdover-expired
                    severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
                    state = CLOCK_STATE_HOLDOVER_EXPIRED
                    collectd.info(
                        f"{PLUGIN} PTP instance {instance} interface {interface}'s state "
                        f"{CLOCK_STATE_HOLDOVER} overwritten to {state} as it has been on "
                        f"holdover over threshold: {delta} > "
                        f"{ctrl.monitoring_parameters['holdover_seconds']}"
                    )
            else:
                # state transition: invalid/unlocked to holdover happened.
                # This happens when last time's actual holdover overwritten to holdover-unstable,
                # this next poll cycle sees actual state still in holdover.
                # Overwrite state and severity, treat still as holdover-unstable.
                # Skipped for a SyncE-only frequency holdover: it is a valid
                # HOLDOVER (traceable to the SyncE frequency source), not an
                # unstable/flapping transition, so it keeps state=HOLDOVER and
                # the holdover timestamp is seeded below.
                if not synce_freq_holdover:
                    severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
                    state = CLOCK_STATE_HOLDOVER_UNSTABLE

        # Reset locked_timestamp, as state changed to holdover/holdover-expired/holdover-unstable
        ctrl.locked_timestamp[interface] = None

    elif state in [CLOCK_STATE_LOCKED,
                   CLOCK_STATE_LOCKED_HO_ACQ]:
        severity = fm_constants.FM_ALARM_SEVERITY_CLEAR
        # Set locked_timestamp if not already have,
        # don't overwrite when already have locked timestamp
        if (
            interface not in ctrl.locked_timestamp or
            not ctrl.locked_timestamp[interface]
        ):
            ctrl.locked_timestamp[interface] = timeutils.utcnow()

    if state == CLOCK_STATE_HOLDOVER:
        # If there is no entry for the current interface,
        # create it and initialize
        if interface not in ctrl.holdover_timestamp or \
           not ctrl.holdover_timestamp[interface]:
            ctrl.holdover_timestamp[interface] = timeutils.utcnow()
        collectd.info(f"{PLUGIN} Holdover timestamp for PHC {interface}: "
                      f"{ctrl.holdover_timestamp[interface]}")
    elif state == CLOCK_STATE_HOLDOVER_EXPIRED:
        # Don't overwrite holdover_timestamp
        pass
    else:
        # locked/invalid/unlocked/holdover-unstable
        ctrl.holdover_timestamp[interface] = None

    if severity == fm_constants.FM_ALARM_SEVERITY_CLEAR:
        if alarm_object.raised is True:
            if clear_alarm(alarm_object.eid) is True:
                alarm_object.severity = \
                    fm_constants.FM_ALARM_SEVERITY_CLEAR
                alarm_object.raised = False
        # Clear pre-existing holdover timestamp
        ctrl.holdover_timestamp[interface] = None
    else:
        # This will keep refreshing the alarm text with major/minor
        # severity and state
        if alarm_object.severity != severity:
            alarm_object.severity = severity
            alarm_object.raised = False
        if alarm_object.raised is False:
            # For a SyncE-only frequency holdover, clarify in the alarm text
            # WHY the state is holdover (the DPLL is still hardware-locked to a
            # SyncE frequency pin but has lost its GNSS/phase reference), so the
            # operator is not left with a bare "holdover" and no cause.
            alarm_state_detail = state
            if state == CLOCK_STATE_HOLDOVER and synce_freq_holdover:
                alarm_state_detail = (
                    f"{state} (SyncE-only frequency holdover; "
                    f"no GNSS/phase reference)")
            rc = raise_alarm(alarm_object.alarm, interface,
                             alarm_state_detail, alarm_object)
            if rc is True:
                alarm_object.raised = True


def check_pin_alarm(instance, alarm_object, interface, state):
    """check pin alarm"""

    ctrl = ptpinstances[instance]
    severity = fm_constants.FM_ALARM_SEVERITY_CLEAR
    if not state and state in [PinState.UNDEFINED,
                               PinState.DISCONNECTED]:
        severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
    elif state in [PinState.SELECTABLE,
                   PinState.CONNECTED]:
        severity = fm_constants.FM_ALARM_SEVERITY_CLEAR

    if severity == fm_constants.FM_ALARM_SEVERITY_CLEAR:
        if alarm_object.raised is True:
            if clear_alarm(alarm_object.eid) is True:
                alarm_object.severity = \
                    fm_constants.FM_ALARM_SEVERITY_CLEAR
                alarm_object.raised = False
    else:
        if alarm_object.severity != severity:
            alarm_object.severity = severity
        if alarm_object.raised is False:
            rc = raise_alarm(alarm_object.alarm, interface,
                             state, alarm_object)
            if rc is True:
                alarm_object.raised = True


def _info_collecting_samples(hostname, instance, offset, gm_identity=None):
    if gm_identity:
        collectd.info("%s %s instance %s is collecting samples [%f] "
                      "with Grand Master %s" %
                      (PLUGIN, hostname, instance,
                       float(offset), gm_identity))
    else:
        collectd.info("%s %s instance %s is collecting samples [%f] "
                      "with GNSS" %
                      (PLUGIN, hostname, instance, float(offset)))


def check_time_drift(instance, gm_identity=None, master_offset=0):
    """Check time drift"""
    collectd.debug(f"{PLUGIN} check_time_drift: %s" % instance)
    ctrl = ptpinstances[instance]
    phc2sys_clock_offset_ns = check_phc2sys_offset()

    set_utc_offset(instance)
    # If phc2sys offset is 0 or matches the ptp4l offset use it, if not it's a configuration error
    utc_offset_ns = ctrl.ptp4l_utc_offset_nanoseconds
    if phc2sys_clock_offset_ns is not None:
        if phc2sys_clock_offset_ns == 0 \
                or phc2sys_clock_offset_ns == ctrl.ptp4l_utc_offset_nanoseconds:
            utc_offset_ns = phc2sys_clock_offset_ns
        else:
            collectd.error("%s phc2sys offset (%s) does not match ptp4l offset (%s)" %
                           (PLUGIN, phc2sys_clock_offset_ns, ctrl.ptp4l_utc_offset_nanoseconds))

    if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
        collectd.info("%s found phc2sys offset %s" %
                      (PLUGIN, phc2sys_clock_offset_ns))
        collectd.info("%s using utc offset %s" % (PLUGIN, utc_offset_ns))
    ctrl.log_throttle_count += 1

    data = subprocess.check_output(
        [PHC_CTL, ctrl.interface, '-q', 'cmp']).decode()
    offset = 0
    if 'offset from CLOCK_REALTIME is' in data:
        raw_offset = float(data.rsplit(' ', 1)[1].strip('ns\n'))

        if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
            _info_collecting_samples(obj.hostname, instance, raw_offset,
                                     gm_identity)
        ctrl.log_throttle_count += 1

        # Manage the sample OOT alarm severity
        severity = fm_constants.FM_ALARM_SEVERITY_CLEAR
        offset = float(abs(raw_offset) - utc_offset_ns)
        fault_offset = master_offset if abs(master_offset) > abs(offset) else offset
        collectd.info("%s instance %s phc offset %f master_offset %f" %
                      (PLUGIN, instance, offset, master_offset))
        if (abs(fault_offset) > ctrl.monitoring_parameters["offset_threshold_major_nsec"]):
            severity = fm_constants.FM_ALARM_SEVERITY_MAJOR
        elif (abs(fault_offset) > ctrl.monitoring_parameters["offset_threshold_minor_nsec"]):
            severity = fm_constants.FM_ALARM_SEVERITY_MINOR

        # Handle clearing of Out-Of-Tolerance alarm
        if severity == fm_constants.FM_ALARM_SEVERITY_CLEAR:
            if ctrl.oot_alarm_object.raised is True:
                if clear_alarm(ctrl.oot_alarm_object.eid) is True:
                    ctrl.oot_alarm_object.severity = \
                        fm_constants.FM_ALARM_SEVERITY_CLEAR
                    ctrl.oot_alarm_object.raised = False

        # Special Case:
        # -------------
        # Don't raise minor alarm when in software timestamping mode.
        # Too much skew in software or legacy mode ; alarm would bounce.
        elif severity == fm_constants.FM_ALARM_SEVERITY_MINOR \
                and obj.mode != 'hardware' \
                and abs(master_offset) > ctrl.monitoring_parameters["offset_threshold_minor_nsec"]:
            collectd.info("%s instance %s minor skew detected, "
                          "not raising OOT alarm in software mode" %
                          (PLUGIN, instance))
            return 0

        else:
            # Handle raising the OOT alarm.
            # Because the polling cycle for the ptp plugin is 30 seconds, we cannot
            # afford to wait two cycles while debouncing the OOT alarm.
            # The previous logic required a skew to be present for 2 consecutive
            # polling cycles before raising the OOT alarm, but this would fail to
            # alarm for transient skews that are present for less than 60 seconds.

            # The OOT alarm is now raised immediately when the skew is detected,
            # and the severity is updated accordingly.

            if ctrl.oot_alarm_object.severity != severity:
                ctrl.oot_alarm_object.severity = severity

            # This will keep refreshing the alarm text with the current
            # skew value.
            #
            # Precision ... (PTP) clocking is out of tolerance by 1004 nsec
            #
            if severity in (fm_constants.FM_ALARM_SEVERITY_MINOR,
                            fm_constants.FM_ALARM_SEVERITY_MAJOR):
                # Handle raising the OOT Alarm.
                rc = raise_alarm(ALARM_CAUSE__OOT, instance, fault_offset)
                if rc is True:
                    ctrl.oot_alarm_object.raised = True

            # Record the value that is alarmable
            if severity != fm_constants.FM_ALARM_SEVERITY_CLEAR:
                collectd.info("%s ; "
                              "PTP instance: %s ; "
                              "Skew:%5d (configured threshold: minor:%d, major:%d)"
                              % (PLUGIN,
                                 instance,
                                 fault_offset,
                                 ctrl.monitoring_parameters["offset_threshold_minor_nsec"],
                                 ctrl.monitoring_parameters["offset_threshold_major_nsec"]))


def check_phc2sys_utc_ahead_of_phc(instance, ctrl):
    """Check if system clock (UTC) is ahead of source clock PHC (TAI).

    For each phc2sys instance, compare the system clock (CLOCK_REALTIME / UTC)
    against the PHC source clock (TAI). If UTC is ahead of TAI (i.e., the PHC
    offset from CLOCK_REALTIME is positive) for consecutive readings, raise a
    warning alarm. A grace counter avoids false positives from transient
    conditions during clock source switchovers or synchronization startup.
    """
    collectd.debug(f"{PLUGIN} check_phc2sys_utc_ahead_of_phc {instance}")

    # Number of consecutive positive readings required before raising alarm
    UTC_AHEAD_GRACE_COUNT = 2

    if ctrl.interface is None:
        collectd.debug(f"{PLUGIN} {instance}: no interface set, skipping "
                       "UTC-ahead-of-PHC check")
        return

    try:
        # Get the PHC offset from CLOCK_REALTIME using phc_ctl cmp
        data = subprocess.check_output(
            [PHC_CTL, ctrl.interface, '-q', 'cmp']).decode()
    except Exception as ex:
        collectd.debug(f"{PLUGIN} {instance}: failed to read PHC offset: {ex}")
        return

    if 'offset from CLOCK_REALTIME is' not in data:
        collectd.debug(f"{PLUGIN} {instance}: unexpected phc_ctl output: {data}")
        return

    # phc_ctl cmp reports: "offset from CLOCK_REALTIME is <value>ns"
    # The value is computed as UTC - PHC(TAI), i.e. CLOCK_REALTIME - PHC.
    # A negative value means PHC (TAI) is ahead of CLOCK_REALTIME (normal).
    # A positive value means CLOCK_REALTIME (UTC) is ahead of PHC (TAI).
    #
    # Normally, PHC (TAI) = UTC + utc_offset (e.g., +37s),
    # so PHC should be ahead of CLOCK_REALTIME, yielding a negative offset.
    # If CLOCK_REALTIME is ahead of PHC, the offset will be positive,
    # indicating an anomalous condition.
    try:
        raw_offset = float(data.rsplit(' ', 1)[1].strip('ns\n'))
    except (ValueError, IndexError) as ex:
        collectd.debug(f"{PLUGIN} {instance}: failed to parse PHC offset: {ex}")
        return

    # raw_offset < 0 means PHC is ahead of CLOCK_REALTIME (normal for TAI vs UTC)
    # raw_offset > 0 means CLOCK_REALTIME (UTC) is ahead of PHC (TAI) - anomalous
    utc_ahead = (raw_offset > 0)

    alarm_obj = ctrl.phc2sys_utc_ahead_of_phc
    if alarm_obj is None:
        return

    if utc_ahead:
        ctrl.phc2sys_utc_ahead_of_phc_count += 1
        if ctrl.phc2sys_utc_ahead_of_phc_count >= UTC_AHEAD_GRACE_COUNT:
            collectd.warning(
                f"{PLUGIN} {instance}: system clock (UTC) is ahead of source "
                f"clock PHC (TAI) by {abs(raw_offset):.0f} ns "
                f"(consecutive readings: {ctrl.phc2sys_utc_ahead_of_phc_count})")
            rc = raise_alarm(ALARM_CAUSE__PHC2SYS_UTC_AHEAD_OF_PHC,
                             instance, raw_offset, alarm_obj)
            if rc is True:
                alarm_obj.raised = True
        else:
            collectd.info(
                f"{PLUGIN} {instance}: system clock (UTC) ahead of PHC (TAI) "
                f"detected (reading {ctrl.phc2sys_utc_ahead_of_phc_count}/"
                f"{UTC_AHEAD_GRACE_COUNT}), waiting for confirmation")
    else:
        # Condition cleared - PHC (TAI) is ahead of UTC as expected
        if ctrl.phc2sys_utc_ahead_of_phc_count > 0:
            ctrl.phc2sys_utc_ahead_of_phc_count = 0
        if alarm_obj.raised is True:
            if clear_alarm(alarm_obj.eid) is True:
                alarm_obj.raised = False
                collectd.info(
                    f"{PLUGIN} {instance}: system clock (UTC) is no longer "
                    f"ahead of source clock PHC (TAI)")


def check_phc2sys_time_drift(instance, ctrl, conf_file):
    collectd.debug(f"{PLUGIN} check_phc2sys_time_drift {instance}")
    # in case of HA, overwrite conf_file with socket_file of active source
    socket = False
    domain_number = ctrl.timing_instance.config["global"].get("domainNumber", "0")
    ha_enabled = ctrl.timing_instance.config["global"].get("ha_enabled", "0")
    if ha_enabled == "1":
        # uds_address of active source
        conf_file = ctrl.timing_instance.config[ctrl.interface].get("ha_uds_address", None)
        if not conf_file:
            collectd.error("%s %s: ha_uds_address not found in config" %
                           (PLUGIN, instance))
            return
        socket = True

    my_identity, gm_present, gm_identity, got_master_offset, master_offset = (
        read_time_status_np(conf_file, is_socket=socket, domain_number=domain_number)
    )
    # When the local ptp4l instance is itself the grand master, the
    # master_offset reported in TIME_STATUS_NP can hold a stale value
    # populated while the instance was still a slave, before it became
    # master. That value is meaningless once the instance is the GM, so
    # ignore it and rely solely on the PHC-to-system offset for the
    # out-of-tolerance alarm logic. Comparing identities (rather than the
    # T-GM flag) also handles the case where a T-GM loses its GNSS signal
    # and locks to an external PTP GM: master_offset becomes meaningful
    # again once my_identity differs from gm_identity.
    if got_master_offset and my_identity != gm_identity:
        check_time_drift(instance, gm_identity, master_offset)
    else:
        check_time_drift(instance, gm_identity)


def is_service_running(ptp_service):
    data = subprocess.check_output([SYSTEMCTL,
                                    SYSTEMCTL_IS_ACTIVE_OPTION,
                                    ptp_service]).decode()
    if data.rstrip() == SYSTEMCTL_IS_ACTIVE_RESPONSE:
        return True
    return False


def is_local_gm(ptp4l_instance):
    ctrl = ptpinstances[ptp4l_instance]
    parent_data_set = query_pmc(
        ptp4l_instance, "PARENT_DATA_SET", query_action="GET")
    ptp4l_grandmaster_identity = parent_data_set.get(
        "grandmasterIdentity", ctrl.ptp4l_grandmaster_identity
    )

    default_data_set = query_pmc(
        ptp4l_instance, "DEFAULT_DATA_SET", query_action="GET")
    ptp4l_clock_identity = default_data_set.get(
        "clockIdentity", ctrl.ptp4l_clock_identity
    )

    if ptp4l_grandmaster_identity == ptp4l_clock_identity:
        return True
    return False


# Set state to the worst (least locked) of state_eec and state_pps
# Priority: LOCKED_HO_ACQ > LOCKED > HOLDOVER > UNLOCKED > INVALID
# Assign a custom order for comparison
def lockstatus_priority(status):
    if status == CLOCK_STATE_LOCKED_HO_ACQ:
        return 5
    elif status == CLOCK_STATE_LOCKED:
        return 4
    elif status == CLOCK_STATE_HOLDOVER:
        return 3
    elif status == CLOCK_STATE_UNLOCKED:
        return 2
    else:
        # Clock state is either INVALID or UNKNOWN
        return 1


def get_dpll_state(base_port):
    """Get current DPLL state for a given base_port.

    Combine the status of EEC and PPS devices and return the worst state
    and pin information.

    SyncE-only frequency holdover: on GNR-D (zl3073x) the SyncE
    recovered-clock pin is a selectable DPLL input. When the time/phase
    reference (GNSS or external 1PPS) is lost the DPLL fails over to SyncE
    and keeps reporting LOCKED / LOCKED_AND_HOLDOVER, so the raw worst-of
    state still looks "locked" even though the node has lost its time
    reference. Per ITU-T G.8275.1 Table 2 this is a time holdover
    (clockClass 7 -> 140), not a locked state.

    This override is applied HERE, at the single point every consumer
    (check_clock_class, check_gnss_signal, check_1pps_signal ->
    check_gnss_alarm) resolves DPLL state, so the clockClass plane, the
    holdover-timestamp lifecycle, and the GNSS-signal-loss alarm all agree.
    Applying it in only one consumer previously left the others (e.g. the
    clock/BC path via check_1pps_signal) treating SyncE-only as locked --
    nulling the holdover timestamp every poll and clearing the alarm.

    The real (SyncE) pin is returned unchanged; only the state is
    reinterpreted as HOLDOVER.
    """
    state_eec, pin_eec = get_netlink_dpll_status(base_port, DeviceType.EEC)
    state_pps, pin_pps = get_netlink_dpll_status(base_port, DeviceType.PPS)

    # Set state to the worst (least locked) of state_eec and state_pps
    # Priority: LOCKED_HO_ACQ > LOCKED > HOLDOVER > UNLOCKED > INVALID
    if lockstatus_priority(state_eec) > lockstatus_priority(state_pps):
        state = state_pps
        pin = pin_pps
    else:
        state = state_eec
        pin = pin_eec

    # Reinterpret a SyncE-only frequency holdover (DPLL reports locked but
    # rides a SyncE pin with no GNSS/EXT time reference) as HOLDOVER. Only
    # evaluate the predicate for the locked states -- the sole case where the
    # DPLL looks locked but may be riding SyncE only -- to avoid an extra
    # netlink read on every poll for genuinely unlocked/holdover states.
    if state in [CLOCK_STATE_LOCKED, CLOCK_STATE_LOCKED_HO_ACQ] \
            and _is_synce_only_frequency_holdover(base_port):
        state = CLOCK_STATE_HOLDOVER

    return state, pin


def _gnss_present_on_device(dpll_interface, device_type):
    """Return True if a GNSS input pin is present on the given DPLL device.

    "Present" means the GNSS pin exists on the device and its state is
    CONNECTED or SELECTABLE -- the GNSS signal is available to the device,
    whether or not it is the currently-selected source. DISCONNECTED,
    UNDEFINED, or absent means the GNSS signal is lost on that device.

    device_type is DeviceType.EEC (frequency) or DeviceType.PPS (phase/time).
    """
    interface = interfaces.get(dpll_interface, None)
    if interface is None:
        return False
    clock_id = interface.get_switch_id()
    device, _ = cgu_handler.cgu_get_current_device_state(clock_id, device_type)
    if device is None:
        return False
    for pin in cgu_handler.search_pins_by_type(
            clock_id, device.dev_id, PinType.GNSS):
        if pin.pin_state in [PinState.CONNECTED, PinState.SELECTABLE]:
            return True
    return False


def get_gnss_source_state(dpll_interface, state):
    """Map the DPLL state to the GNSS per-source state by GNSS pin presence.

    GNSS is the per-source-healthy signal only when its pin is present
    (CONNECTED or SELECTABLE) on BOTH DPLL devices -- the EEC (frequency) and
    the PPS (phase/time). A genuine GNSS lock drives both; the PTP backhaul
    (SDP0) connects only its PPS pin (its EEC pin stays disconnected), so
    "GNSS present on both devices" is true only for a real GNSS source, never
    a backhaul failover. Keying on the GNSS pin's own state -- rather than on
    which pin the DPLL is currently selecting -- keeps the alarm correct for
    any input-priority configuration: a healthy GNSS that is merely not the
    selected master (e.g. a config where the backhaul outranks GNSS, leaving
    GNSS SELECTABLE) is still reported healthy.

    When GNSS is not present on both devices, report HOLDOVER so the GNSS
    alarm raises/escalates regardless of what the DPLL fell back to (backhaul,
    SyncE, or nothing).

    Only applied when dpll-mgr is present: the GNSS<->backhaul failover that
    creates this ambiguity exists only with dpll-mgr. Without it a locked DPLL
    is a valid source (pure-GNSS grand master, or a configured SMA/EXT source)
    and the state is returned unchanged -- a no-op on non-dpll-mgr configs.
    """
    if _dpll_mgr_instance_name is None:
        return state    # no dpll-mgr -> no failover ambiguity -> unchanged
    if _gnss_present_on_device(dpll_interface, DeviceType.EEC) and \
            _gnss_present_on_device(dpll_interface, DeviceType.PPS):
        return state    # GNSS present on both devices -> real source, unchanged
    return CLOCK_STATE_HOLDOVER


def block_ptp_traffic(instance_name, iface):
    """Block incoming PTP traffic on an interface using ethtool.

    ethtool NIC filters operate at the physical interface level. If iface
    is a virtual/VLAN interface, resolve its physical parent first.
    """
    phys_iface = resolve_parent_interface(iface) or iface
    try:
        output = subprocess.check_output(
            [ETHTOOL, '-N', phys_iface, 'flow-type', 'ether',
             'proto', '0x88f7', 'action', '-1']).decode()
        match = re.search(r'Added rule with ID (\d+)', output)
        if match:
            ethtool_rule_ids[iface] = match.group(1)
            collectd.info("%s instance %s Blocked PTP traffic on %s, rule ID %s"
                          % (PLUGIN, instance_name, phys_iface, ethtool_rule_ids[iface]))
    except subprocess.CalledProcessError as exc:
        collectd.error("%s instance %s Failed to block PTP traffic on %s: %s"
                       % (PLUGIN, instance_name, phys_iface, exc))


def unblock_ptp_traffic(instance_name, iface):
    """Remove a previously added PTP traffic block rule on an interface.

    ethtool NIC filters operate at the physical interface level. If iface
    is a virtual/VLAN interface, resolve its physical parent first.
    """
    phys_iface = resolve_parent_interface(iface) or iface
    rule_id = ethtool_rule_ids.pop(iface, None)
    if rule_id:
        try:
            subprocess.check_call(
                [ETHTOOL, '-N', phys_iface, 'delete', rule_id])
            collectd.info("%s instance %s Unblocked PTP traffic on %s, deleted rule ID %s"
                          % (PLUGIN, instance_name, phys_iface, rule_id))
        except subprocess.CalledProcessError as exc:
            collectd.error("%s instance %s Failed to unblock PTP traffic on %s: %s"
                           % (PLUGIN, instance_name, phys_iface, exc))


def restart_ptp4l_service(instance_name):
    """Restart the ptp4l service for the given instance."""
    ptp4l_service = PTP_INSTANCE_TYPE_PTP4L + '@' + instance_name + '.service'
    try:
        subprocess.check_call([SYSTEMCTL, 'restart', ptp4l_service])
        collectd.info("%s Restarted %s" % (PLUGIN, ptp4l_service))
    except subprocess.CalledProcessError as exc:
        collectd.error("%s Failed to restart %s: %s"
                       % (PLUGIN, ptp4l_service, exc))


def workaround_for_stale_parent_data_set(
        instance_name,
        previous_clock_class,
        new_clock_class,
):
    # Workaround for buggy linuxptp ptp4l parent_data_set in T-GM
    # T-GM (-s nmea) node's PTP4l instances -- when connected to
    # T-BC node's PTP4l instances that has clockclass 135/165, stucks
    # with 135/165 clockclass on parent_data_set when announce message
    # receieved earlier than setting "SET GRANDMASTER_SETTINGS_NP
    # ClockClass 6/7" happens, and it don't get re-synced.
    # As side effect, connected T-BC receives same announcement of
    # clockclass of 135/165, and the portstate always stuck as master.
    #
    # As workaround, when the GRANDMASTER_SETTINGS_NP transitions from
    # 248 -> 6, we are checking PARENT_DATA_SET has stale 135/165 clockclass
    # if so, we do block incoming ptp traffic (instead of restarting
    # connected T-BC ptp4l service) and restart ptp4l service.
    # Restarting service again triggers 248-> 6 transition here, and
    # then we unblock incoming ptp traffic.
    if (
        previous_clock_class == CLOCK_CLASS_248
        and new_clock_class == CLOCK_CLASS_6
    ):
        ctrl = ptpinstances[instance_name]
        data = query_pmc(instance_name, 'PARENT_DATA_SET', query_action='GET')
        parent_clock_class = data.get('gm.ClockClass', CLOCK_CLASS_248)
        if parent_clock_class in (CLOCK_CLASS_135, CLOCK_CLASS_165):
            for iface in ctrl.timing_instance.interfaces:
                # block ingress ptp traffic
                block_ptp_traffic(instance_name, iface)
            restart_ptp4l_service(instance_name)
        else:
            # unblock ingress ptp traffic
            for iface in ctrl.timing_instance.interfaces:
                unblock_ptp_traffic(instance_name, iface)


def _is_synce_only_frequency_holdover(primary_nic):
    """Return True for a SyncE-only frequency holdover with no time reference.

    That is, the DPLL is locked to a SyncE frequency pin but has no time/phase
    reference (GNSS or external 1PPS).

    On GNR-D (zl3073x) the SyncE recovered-clock pin is a selectable DPLL
    input. When GNSS is lost the DPLL fails over to SyncE and keeps reporting
    LOCKED/LOCKED_AND_HOLDOVER, so the worst-of get_dpll_state() still looks
    "locked". Frequency is still traceable via SyncE, but the T-GM has lost
    its time/phase reference and must NOT advertise clockClass 6.

    Per ITU-T G.8275.1 Table 2, a T-GM in time holdover within specification
    that remains traceable to a Category-1 physical-layer frequency source
    (SyncE) advertises clockClass 7 with timeTraceable=TRUE and
    frequencyTraceable=TRUE, degrading to 140/150/160 as the time-holdover
    specification is exceeded.

    Returns True only when a SyncE pin is the active reference AND no GNSS or
    external phase reference is present on either DPLL device.
    """
    pps_state, pps_pin = get_netlink_dpll_status(primary_nic, DeviceType.PPS)
    eec_state, eec_pin = get_netlink_dpll_status(primary_nic, DeviceType.EEC)

    def _is_time_ref(pin):
        # A valid time/phase reference is GNSS or an external 1PPS
        # (backhaul SDP / SMA), not a frequency-only SyncE recovered clock.
        return pin is not None and pin.pin_type in [PinType.GNSS, PinType.EXT]

    def _is_synce(pin):
        if pin is None:
            return False
        if pin.pin_type == PinType.SYNCE:
            return True
        # Some boards (e.g. Dell GNR-D, BIOS 1.3.15) describe the SyncE
        # inputs as 'mux' in the ACPI table instead of 'synce-eth-port'.
        # 'mux' is not specific to SyncE (E810 RCLK pins are also 'mux'),
        # so accept it only on the zl3073x SyncE input labels.
        return (pin.pin_type == PinType.MUX
                and pin.pin_package_label in ZL3073X_SYNCE_INPUT_LABELS)

    have_time_ref = _is_time_ref(pps_pin) or _is_time_ref(eec_pin)
    have_synce_freq = _is_synce(pps_pin) or _is_synce(eec_pin)

    if have_synce_freq and not have_time_ref:
        collectd.info(
            f"{PLUGIN} SyncE-only frequency holdover on {primary_nic}: "
            f"time reference lost, DPLL locked to SyncE "
            f"(pps={pps_pin.pin_type.value if pps_pin else None}, "
            f"eec={eec_pin.pin_type.value if eec_pin else None})")
        return True
    return False


def _cc6_passthrough_enabled():
    """Return True if the operator has not disabled cc6 passthrough.

    The toggle is a collectd monitoring-section parameter on the dpll-mgr
    instance, default enabled. Reads from the dpll-mgr
    instance's monitoring_parameters; absence of the key means default-on.
    """
    ctrl = ptpinstances.get(_dpll_mgr_instance_name) if _dpll_mgr_instance_name \
        else None
    if ctrl is None:
        return True
    value = ctrl.monitoring_parameters.get(CLOCKCLASS_PASSTHROUGH_PARAM, 'enabled')
    return str(value).strip().lower() not in ('disabled', '0', 'false', 'no')


def _clockclass_extended_relay_enabled():
    """Return True if the extended-clockClass relay is enabled (default on).

    Per G.8275.1 Table 2 NOTE 3 the extended range (140/150/160/165) relay is
    an OPTION; this toggle is the operator opt-out. Monitoring-section param on
    the dpll-mgr instance; absence of the key means default-on.
    """
    ctrl = ptpinstances.get(_dpll_mgr_instance_name) if _dpll_mgr_instance_name \
        else None
    if ctrl is None:
        return True
    value = ctrl.monitoring_parameters.get(
        CLOCKCLASS_EXTENDED_RELAY_PARAM, 'enabled')
    return str(value).strip().lower() not in ('disabled', '0', 'false', 'no')


def _backhaul_forwardable_clock_class():
    """Return the backhaul GM dataset triple to forward, or None.

    Returns a dict {clockClass, clockAccuracy, offsetScaledLogVariance} read
    from the SAME backhaul PARENT_DATA_SET so the advertised fronthaul dataset
    is self-consistent (G.8275.1 Table V.2 -- a relayed
    clockClass must never be paired with a local-bucket 0xfe/0xffff). Returns
    None (fail-safe to the local holdover ladder) when the backhaul is not a
    usable time source to pass through.

    Forwarding decision (G.8275.1 Table 2 NOTE 3 -- a locked T-BC reflects its
    current parent's dataset downstream):
      - the backhaul leader's port is SLAVE/UNCALIBRATED (gmPresent), and
      - the received clockClass is either locked/traceable (6..127) OR, when
        the operator extended-relay toggle is enabled, an out-of-spec class the
        T-BC may optionally relay (140/150/160/165), OR a free-running parent
        (248, which check_clock_class() only advertises after it has been seen
        on FREERUN_RELAY_CONFIRM_POLLS consecutive polls). 255 is never
        relayed.

    Queries the backhaul PTP4L instance (_dpll_mgr_backhaul_instance, the one
    flagged is_managed_by_dpll_mgr, e.g. 'ptp01bh'), NOT the dpll-mgr/clock
    instance which has no ptp4l UDS.
    """
    forwarded = _backhaul_forwardable_dataset()
    if forwarded is None:
        _bh_time_properties_cache.clear()
    return forwarded


def _backhaul_forwardable_dataset():
    """Build the forwardable backhaul dataset, or None (see caller)."""
    if not _dpll_mgr_backhaul_instance:
        return None

    parent_data_set = query_pmc(
        _dpll_mgr_backhaul_instance, 'PARENT_DATA_SET', query_action='GET')
    gm_clock_class = parent_data_set.get('gm.ClockClass')
    if gm_clock_class is None:
        return None
    gm_clock_class = str(gm_clock_class)

    forwardable = (gm_clock_class in CLOCKCLASS_LOCKED_FORWARDABLE
                   or gm_clock_class in CLOCKCLASS_FREERUN_FORWARDABLE)
    if (not forwardable
            and gm_clock_class in CLOCKCLASS_EXTENDED_FORWARDABLE
            and _clockclass_extended_relay_enabled()):
        forwardable = True
    if not forwardable:
        return None

    port_data_set = query_pmc_indexed(
        _dpll_mgr_backhaul_instance, 'PORT_DATA_SET', query_action='GET')
    port_healthy = any(
        pds.get('portState') in ('UNCALIBRATED', 'SLAVE')
        for pds in port_data_set.values()
    )
    if not port_healthy:
        return None

    # Forward the FULL dataset from the same backhaul instance so the
    # advertised fronthaul GM dataset is self-consistent with what the backhaul
    # receiver actually got. Fall back to the G.8275.1 PRTC defaults only when a
    # field is absent (older ptp4l), never to the local freerun bucket.
    fwd_accuracy = str(parent_data_set.get(
        'gm.ClockAccuracy', G8275_CLOCK_ACCURACY_PRTC))
    fwd_oslv = str(parent_data_set.get(
        'gm.OffsetScaledLogVariance', G8275_OFFSET_SCALED_LOG_VARIANCE_PRTC))
    # timeSource and currentUtcOffsetValid are NOT in PARENT_DATA_SET; read the
    # backhaul receiver's TIME_PROPERTIES_DATA_SET so the relayed timeSource
    # reflects the real upstream source (not the local GPS default) and the
    # UTC-offset-valid flag mirrors the backhaul instead of being forced true.
    bh_time_properties = query_pmc(
        _dpll_mgr_backhaul_instance, 'TIME_PROPERTIES_DATA_SET',
        query_action='GET')
    forwarded = {
        'clockClass': gm_clock_class,
        'clockAccuracy': fwd_accuracy,
        'offsetScaledLogVariance': fwd_oslv,
    }
    if bh_time_properties:
        _bh_time_properties_cache.clear()
        _bh_time_properties_cache.update(bh_time_properties)
        # Query worked: a field missing from the reply (older ptp4l) falls back
        # to the G.8275.1 defaults.
        forwarded['timeSource'] = str(bh_time_properties.get(
            'timeSource', G8275_TIME_SOURCE_DEFAULT))
        forwarded['currentUtcOffsetValid'] = int(bh_time_properties.get(
            'currentUtcOffsetValid', 0))
    else:
        # The PARENT_DATA_SET read worked but this one did not. Reuse the last
        # good read rather than relaying the defaults for a poll; with none
        # yet, leave the fields out so the callers keep their own values.
        bh_time_properties = dict(_bh_time_properties_cache)
        collectd.warning(
            "%s TIME_PROPERTIES_DATA_SET query failed on %s: %s"
            % (PLUGIN, _dpll_mgr_backhaul_instance,
               "reusing last good values" if bh_time_properties
               else "no previous values, not relaying them"))
        for key, cast in (('timeSource', str), ('currentUtcOffsetValid', int)):
            if key in bh_time_properties:
                forwarded[key] = cast(bh_time_properties[key])
    # timeTraceable and frequencyTraceable are relayed from the parent as well
    # (G.8275.1 clause 6.4 NOTE 3 / Table V.3 locked mode): a T-BC passes the
    # parent's traceability downstream regardless of its own physical-layer
    # traceability. Absent on older ptp4l -> the caller keeps the Table 2
    # per-class default.
    for key in ('timeTraceable', 'frequencyTraceable'):
        if key in bh_time_properties:
            forwarded[key] = int(bh_time_properties[key])
    return forwarded


def _ts2phc_is_dpll_mgr_channel(base_port):
    """Return True if a dpll-mgr gearshift ts2phc disciplines this base_port.

    The channel is one of the dpll-mgr gearshift channels (ts2_0/ts2_1).

    Config-time only -- it asks whether the channel EXISTS, not whether it is
    currently DRIVE. A generic ts2phc that is a dpll-mgr gearshift channel is
    provably GNSS/DPLL-disciplined (the GNR-D E830 hybrid case), so its leader
    is a T-GM. Live DRIVE custody is a separate question answered by
    _leader_custody_confirmed() for the clockClass passthrough override.
    """
    ts2phc_instance = ts2phc_instance_map.get(base_port)
    if not ts2phc_instance:
        return False
    # No dpll-mgr gearshift channels exist on this node (no dpll-mgr instance):
    # a generic ts2phc here is a plain T-BC relay, not DPLL-disciplined. Short
    # out before touching the ts2phc instance config — this is the common
    # non-dpll-mgr case and keeps the T-BC-relay path free of a dpll-mgr probe.
    if not _dpll_mgr_ts2phc_channel_by_uds:
        return False
    ts2phc_ctrl = ptpinstances.get(ts2phc_instance)
    if ts2phc_ctrl is None or ts2phc_ctrl.timing_instance is None:
        return False
    config = ts2phc_ctrl.timing_instance.config
    ts2phc_uds = None
    try:
        if config.has_section('global'):
            ts2phc_uds = config['global'].get('uds_address')
    except (TypeError, KeyError, AttributeError):
        # Malformed / unexpected config object -> cannot confirm a dpll-mgr
        # channel; treat as not-a-channel (fail safe to T-BC relay handling).
        return False
    if not ts2phc_uds:
        return False
    return _dpll_mgr_ts2phc_channel_by_uds.get(ts2phc_uds) is not None


def is_prtc_traceable_leader(base_port):
    """Return True if this leader is PRTC-traceable and handled as a T-GM.

    A PRTC-traceable leader (its PHC disciplined by a PRTC-traceable ts2phc)
    is handled as a T-GM in check_clock_class().

    PRTC-traceable means either:
      - a classic NMEA ts2phc (get_ts2phc_source(base_port) == 'nmea'), or
      - a "-s generic" ts2phc that is a dpll-mgr gearshift channel, i.e. driven
        by the GNSS-disciplined DPLL (the GNR-D E830 hybrid case).

    Off a dpll-mgr host the second clause is always False, so this reduces to
    source == 'nmea' -- identical to the pre-change behaviour for legacy
    single-NMEA T-GMs and T-BC relays.
    """
    source = get_ts2phc_source(base_port)
    if source == 'nmea':
        return True
    if source == 'generic' and _ts2phc_is_dpll_mgr_channel(base_port):
        return True
    return False


def _leader_custody_confirmed(base_port):
    """Return True if this leader's PHC is provably DRIVE-disciplined.

    Two custody paths:

    1. ts2phc custody (State-1, GNSS present): resolve the leader's base_port ->
       ts2phc instance (ts2phc_instance_map) -> its uds_address -> dpll-mgr
       gearshift channel (ts2_0/ts2_1) -> gear; DRIVE means the leader's ts2phc
       disciplines its PHC. Unknown custody (channel absent/unmapped, WI-1 not
       present) fails safe to False.

    2. ptp_bh custody (State-2, GNSS lost): when the leader sits on the backhaul
       ptp4l's PHC base_port, the GNSS ts2phc (ts2_0) PARKs and the backhaul
       ptp4l disciplines that PHC via gearshift ptp_bh=DRIVE. In that case the
       leader's custody is proven by ptp_bh=DRIVE, NOT by its ts2phc channel
       (which is correctly parked). Scoped strictly to the backhaul base_port so
       it never confirms custody for a leader (e.g. E830) that ptp_bh does not
       discipline.

    Returns True if either path confirms DRIVE custody.
    """
    status = _dpll_mgr_status.read()
    if not status:
        return False
    gearshift = status.get('gearshift', {})

    # Path 2 (State-2): leader on the backhaul PHC base_port, ptp_bh DRIVE.
    if (_dpll_mgr_backhaul_base_port is not None
            and base_port == _dpll_mgr_backhaul_base_port
            and gearshift.get('ptp_bh') == GEARSHIFT_DRIVE):
        return True

    # Path 1 (State-1): the leader's own ts2phc channel is DRIVE.
    ts2phc_instance = ts2phc_instance_map.get(base_port)
    if not ts2phc_instance:
        return False

    ts2phc_ctrl = ptpinstances.get(ts2phc_instance)
    if ts2phc_ctrl is None or ts2phc_ctrl.timing_instance is None:
        return False

    config = ts2phc_ctrl.timing_instance.config
    ts2phc_uds = None
    if config.has_section('global'):
        ts2phc_uds = config['global'].get('uds_address')
    if not ts2phc_uds:
        return False

    channel_name = _dpll_mgr_ts2phc_channel_by_uds.get(ts2phc_uds)
    if channel_name is None:
        return False

    gear = gearshift.get(channel_name)
    return gear == GEARSHIFT_DRIVE


def _dpll_reference_switch_in_progress(base_port, cached_state=None):
    """Return True if the PPS DPLL serving base_port is switching references.

    On GNR-D the zl3073x does not switch references hitlessly. When dpll-mgr
    drops the active time reference (e.g. SDP0 after the backhaul goes
    LISTENING), or a higher-priority reference returns (revertive switch),
    the PPS DPLL reports HOLDOVER for ~10-12 s while it locks the other
    input, even though that input is live the whole time. The EEC
    (frequency) DPLL stays locked throughout.

    This is a switch, not a loss of time traceability, when the PPS DPLL is in
    HOLDOVER and at least one dpll-mgr time-reference input on it is
    SELECTABLE or CONNECTED. The zl3073x reports an input with no signal as
    DISCONNECTED, and dpll-mgr disconnects the SDP inputs when the backhaul has
    no grandmaster, so on a genuine total loss no time reference qualifies and
    this returns False.

    The class decision earlier in the poll uses the DPLL state cached at the
    start of the poll, while dpll-mgr's status.json may already be newer, so
    the two can disagree around a switch (the cache can say locked while
    dpll-mgr has entered holdover, and the reverse at lock completion, which
    would produce a free-run 248). This check therefore reads the pins
    fresh. It also returns True when the cached state was HOLDOVER but the
    fresh dump shows the DPLL locked on a time reference: the switch has just
    completed and the degraded class computed from the stale state must not
    be written. cached_state is passed only for local decisions (not for a
    relayed backhaul class).

    Only applies on a dpll-mgr host with a parsed pin map. SyncE (MUX) inputs
    are excluded: a frequency-only input does not restore time traceability.
    Lock status and pin states are taken from the same netlink pin dump so they
    are mutually consistent.
    """
    if not _dpll_mgr_instance_name or not _dpll_mgr_time_ref_labels:
        return False
    interface = interfaces.get(base_port, None)
    if interface is None:
        return False
    clock_id = interface.get_switch_id()
    pins = cgu_handler.read_input_pins_now(clock_id, DeviceType.PPS)
    if not pins:
        return False
    time_refs = [pin for pin in pins
                 if pin.pin_package_label in _dpll_mgr_time_ref_labels
                 and pin.pin_type != PinType.MUX]
    lock = pins[0].lock_status
    if lock == CLOCK_STATE_HOLDOVER:
        # Switching: holding over while another time reference is live.
        return any(pin.pin_state in (PinState.SELECTABLE, PinState.CONNECTED)
                   for pin in time_refs)
    if cached_state == CLOCK_STATE_HOLDOVER and \
            lock in (CLOCK_STATE_LOCKED, CLOCK_STATE_LOCKED_HO_ACQ):
        # Switch just completed: the poll's cached HOLDOVER is stale.
        return any(pin.pin_state == PinState.CONNECTED for pin in time_refs)
    return False


def _reference_switch_hold(ctrl, instance, base_port, cached_state=None):
    """Return True if this poll should hold the advertised class.

    Holds while _dpll_reference_switch_in_progress() is True, for at most
    DPLL_REF_SWITCH_HOLD_MAX_SECONDS from the first poll that saw the switch.
    Tracks the start per leader in ctrl.ptp4l_ref_switch_since.
    """
    if not _dpll_reference_switch_in_progress(base_port, cached_state):
        ctrl.ptp4l_ref_switch_since = None
        return False
    now = timeutils.utcnow()
    since = getattr(ctrl, 'ptp4l_ref_switch_since', None)
    if since is None:
        ctrl.ptp4l_ref_switch_since = now
        since = now
    hold_max = DPLL_REF_SWITCH_HOLD_MAX_SECONDS
    elapsed = timeutils.delta_seconds(since, now)
    if elapsed > hold_max:
        collectd.info(
            "%s %s DPLL reference switch still in progress after %.0fs "
            "(> %ds): no longer holding clockClass"
            % (PLUGIN, instance, elapsed, hold_max))
        return False
    collectd.info(
        "%s %s DPLL reference switch in progress (%.0fs): holding "
        "advertised clockClass and announce fields"
        % (PLUGIN, instance, elapsed))
    return True


def _local_prtc_is_active_reference():
    """Return whether dpll-mgr says the local PRTC (GNSS) is the active source.

    On a dpll-mgr host the DPLL lock state and a running ts2phc do not tell
    which reference the DPLL is locked to. With PTP as the primary source the
    DPLL is LOCKED to SDP0 (the backhaul) while the GNSS ts2phc keeps running
    PARKed, so the old "ts2phc running + DPLL locked" test wrongly reads the
    leader as locally GNSS-locked, which blocks the backhaul relay.

    dpll-mgr gearshift says which source disciplines the PHCs: ptp_bh=DRIVE
    means the backhaul is the active reference. status.json is only rewritten
    on a master/lock/gear change, so its age is not a freshness signal; the
    gearshift it holds is current until the next change.

    Returns False when ptp_bh is DRIVE, True when a gearshift is published and
    ptp_bh is not DRIVE, and None when this is not a dpll-mgr host or there is
    no usable status (caller keeps its legacy decision).
    """
    if not _dpll_mgr_instance_name:
        return None
    status = _dpll_mgr_status.read()
    if not status:
        return None
    gearshift = status.get('gearshift')
    if not isinstance(gearshift, dict) or 'ptp_bh' not in gearshift:
        return None
    return gearshift.get('ptp_bh') != GEARSHIFT_DRIVE


def _local_gnss_locked(is_ts2phc_running, state):
    """Return True if this leader is locally GNSS/PRTC-locked.

    Legacy test: ts2phc running and DPLL LOCKED/LOCKED_HO_ACQ. On a dpll-mgr
    host it is additionally False while the backhaul is the active reference
    (see _local_prtc_is_active_reference).
    """
    legacy = bool(
        is_ts2phc_running
        and state in [CLOCK_STATE_LOCKED, CLOCK_STATE_LOCKED_HO_ACQ])
    if not legacy:
        return False
    return _local_prtc_is_active_reference() is not False


def _cc6_passthrough_class(ctrl, base_port, local_gnss_locked=False,
                           instance=None):
    """Return the forwarded backhaul GM dataset triple for this leader, or None.

    Applies the full per-leader passthrough decision:
    toggle enabled AND a dpll-mgr host AND this leader is NOT itself a locally
    GNSS/ts2phc-locked T-GM AND backhaul really locked AND this leader's
    custody confirmed DRIVE. Returns the backhaul GM dataset dict
    {clockClass, clockAccuracy, offsetScaledLogVariance} to advertise, or None
    to fall back to local behaviour.

    The local-GNSS-lock gate is the precedence rule (recovery /
    latch fix): a leader that has reacquired its own PRTC is a T-GM in its own
    right and MUST advertise its local class (cc6), never a stale relayed
    backhaul class. The relay applies only while the DUT is actually
    backhaul-sourced.

    Each gate that fails logs at debug level which gate declined, so a field
    "why isn't passthrough firing?" question is answerable from /var/log
    without re-instrumenting the plugin. Debug level keeps steady-state logs
    quiet.
    """
    if instance is None:
        instance = getattr(ctrl, 'instance_name', '?')
    if not _cc6_passthrough_enabled():
        collectd.debug("%s %s cc6 passthrough declined: operator toggle disabled"
                       % (PLUGIN, instance))
        return None
    if not _dpll_mgr_instance_name:
        collectd.debug("%s %s cc6 passthrough declined: not a dpll-mgr host"
                       % (PLUGIN, instance))
        return None
    if local_gnss_locked:
        collectd.debug("%s %s cc6 passthrough declined: leader is locally "
                       "GNSS/PRTC-locked (local class wins)"
                       % (PLUGIN, instance))
        return None
    forwardable = _backhaul_forwardable_clock_class()
    if forwardable is None:
        collectd.debug("%s %s cc6 passthrough declined: backhaul not forwardable "
                       "(not really locked / pmc empty)" % (PLUGIN, instance))
        return None
    if not _leader_custody_confirmed(base_port):
        collectd.debug("%s %s cc6 passthrough declined: leader custody on "
                       "base_port %s not confirmed DRIVE"
                       % (PLUGIN, instance, base_port))
        return None
    return forwardable


def _dpll_mgr_status_age_s(status):
    """Return the age in seconds of a dpll-mgr status snapshot, or None.

    The age is now minus the snapshot's 'timestamp' field (ISO 8601 UTC,
    e.g. '2026-11-18T15:35:07.972Z'). Returns None when the field is missing
    or unparseable. A negative age (clock skew) is clamped to 0.
    """
    stamp = status.get('timestamp') if status else None
    if not stamp:
        return None
    written = None
    for fmt in ('%Y-%m-%dT%H:%M:%S.%fZ', '%Y-%m-%dT%H:%M:%SZ'):
        try:
            written = datetime.datetime.strptime(str(stamp), fmt)
            break
        except (TypeError, ValueError):
            continue
    if written is None:
        return None
    try:
        age = (timeutils.utcnow() - written).total_seconds()
    except (TypeError, AttributeError):
        return None
    return max(age, 0.0)


def _dpll_mgr_holdover_elapsed_s(status):
    """Return the live seconds elapsed in DPLL holdover, or None.

    dpll-mgr computes holdover_duration_s when it writes status.json, and it
    writes the file only on a lock, master or pin-state change. In a steady
    holdover the file is not rewritten, so holdover_duration_s stays at the
    value it had at the last write (about 0 on holdover entry). The live value
    is therefore holdover_duration_s plus the age of the snapshot.

    Falls back to the raw holdover_duration_s if the snapshot has no usable
    timestamp (older dpll-mgr). Returns None if holdover_duration_s is absent
    or unusable.
    """
    if not status or 'holdover_duration_s' not in status:
        return None
    try:
        duration = float(status.get('holdover_duration_s'))
    except (TypeError, ValueError):
        return None
    age = _dpll_mgr_status_age_s(status)
    if age is None:
        return duration
    return duration + age


def _backhaul_holdover_clock_class(ctrl, base_port, ho_timer_interface,
                                   instance=None):
    """Return the local T-BC holdover clockClass on genuine backhaul loss, or None.

    This is the fail-over companion to _cc6_passthrough_class(). The passthrough
    relays the upstream backhaul GM's clockClass while the backhaul is really
    locked (SLAVE + gmPresent). When the backhaul is genuinely LOST, the
    passthrough declines (returns None); without this helper the leader falls
    through to free-run clockClass 248 even though the DPLL is actively holding
    over on its oscillator -- a G.8275.1 non-conformance (a T-BC that was locked
    to a usable parent must advertise the holdover ladder 135 -> 165, not 248).

    This returns the T-BC holdover class ONLY when all of the following hold,
    which together uniquely identify a backhaul-sourced leader whose backhaul
    parent is lost while the node is genuinely holding over:

      * this is a dpll-mgr host, and
      * this leader's PHC is DRIVE-disciplined from the backhaul
        (_leader_custody_confirmed -- true in State-2 via gearshift ptp_bh=DRIVE,
        and it stays DRIVE through a DPLL holdover), and
      * the backhaul is no longer really locked
        (_backhaul_forwardable_clock_class() is None), and
      * dpll-mgr reports in_holdover AND ever_locked -- i.e. the DPLL is
        actively holding over having previously been locked (not a cold-start
        free-run, and not a genuinely-unlocked node).

    A GNSS-sourced T-GM leader never satisfies the custody gate, so this path is
    disjoint from the GNSS/ts2phc free-run -> 248 behaviour.

    dpll-mgr's in_holdover/ever_locked are used ONLY as the gate (DPLL state).
    The within-spec 135 -> out-of-spec 165 transition is timed by collectd's own
    holdover_timestamp against holdover_seconds -- the same control-plane
    mechanism as the existing local ladders. dpll-mgr's holdover_duration_s is
    the gearshift-tier timer and is deliberately NOT used for the clockClass
    budget.

    Per G.8275.1 Appendix VII the landing value is gated on the pre-loss parent
    class: a parent that was within-spec (6/7/135) permits 135 first; a parent
    already out-of-spec (140/150/160/165) goes straight to 165.
    ctrl.ptp4l_clock_class holds the last class this leader advertised (the
    relayed parent class while the passthrough was active).

    Returns a (clock_class, time_traceable, frequency_traceable) tuple, or None
    to leave the caller's local decision untouched (fail-safe). A DPLL
    reference switch in progress is handled by the caller
    (_reference_switch_hold), not here.
    """
    if not _dpll_mgr_instance_name:
        return None
    if not _leader_custody_confirmed(base_port):
        return None
    if _backhaul_forwardable_clock_class() is not None:
        # Backhaul still really locked -- not a loss; passthrough handles it.
        return None

    status = _dpll_mgr_status.read()
    if not status:
        return None
    if not status.get('in_holdover') or not status.get('ever_locked'):
        # Not holding over (genuine free-run), or never locked (cold start):
        # fall through to the caller's existing free-run decision (248).
        return None

    if instance is None:
        instance = getattr(ctrl, 'instance_name', '?')

    # Pre-loss PARENT class: the genuine backhaul GM clockClass this leader
    # last relayed (latched in ptp4l_parent_pre_loss_class while the passthrough
    # was active), NOT this leader's own last-advertised clockClass. On a
    # consecutive-cycle holdover re-run the leader's own class is its prior 165,
    # which would wrongly skip 135; the latched parent class is still the
    # within-spec 6/7/135 that gates 135 first per G.8275.1 App. VII. Falls back
    # to the leader's own class only if nothing was latched (older state), then
    # to 248.
    pre_loss_class = str(
        getattr(ctrl, 'ptp4l_parent_pre_loss_class', None)
        or getattr(ctrl, 'ptp4l_clock_class', CLOCK_CLASS_248))
    # A free-running parent (248) has no holdover specification to spend: this
    # leader was never within spec, so it goes straight to the out-of-spec class.
    parent_was_out_of_spec = pre_loss_class in (
        CLOCK_CLASS_140, CLOCK_CLASS_150, CLOCK_CLASS_160, CLOCK_CLASS_165,
        CLOCK_CLASS_248)

    # collectd owns the within-spec clock: seed our own holdover timestamp,
    # then age it against holdover_seconds. Anchor t0 to the ACTUAL DPLL
    # holdover entry rather than the first collectd poll that observes it:
    # back-date the seed by the live elapsed holdover time
    # (_dpll_mgr_holdover_elapsed_s: holdover_duration_s plus snapshot age).
    # This removes the detection lag (collectd poll cadence + relay-cache
    # latency) that otherwise pushed the 135->165 boundary later than the
    # configured holdover_seconds window. Fall back to "now" if the field is
    # missing/unusable (older dpll-mgr).
    if (ho_timer_interface not in ctrl.holdover_timestamp
            or not ctrl.holdover_timestamp[ho_timer_interface]):
        seed = timeutils.utcnow()
        elapsed = _dpll_mgr_holdover_elapsed_s(status) or 0
        if elapsed > 0:
            seed = seed - datetime.timedelta(seconds=elapsed)
        ctrl.holdover_timestamp[ho_timer_interface] = seed
        collectd.info(
            "%s %s backhaul-loss T-BC holdover: seeding holdover timestamp "
            "%s (PHC %s, back-dated %ss from dpll-mgr holdover entry)"
            % (PLUGIN, instance, ctrl.holdover_timestamp[ho_timer_interface],
               ho_timer_interface, elapsed))

    delta = timeutils.delta_seconds(
        ctrl.holdover_timestamp[ho_timer_interface], timeutils.utcnow())
    within_spec = (
        not parent_was_out_of_spec
        and delta <= ctrl.monitoring_parameters['holdover_seconds'])

    if within_spec:
        # T-BC in holdover, within holdover specification (G.8275.1 Table 2).
        # frequencyTraceable per Table 2 NOTE 2: a SyncE-disciplined holdover
        # stays traceable to a Category-1 physical-layer source; a plain
        # oscillator holdover does not.
        freq_traceable = _is_synce_only_frequency_holdover(base_port)
        return (CLOCK_CLASS_135, True, freq_traceable)

    # T-BC in holdover, out of holdover specification (G.8275.1 Table 2):
    # clockClass 165, timeTraceable FALSE.
    return (CLOCK_CLASS_165, False, False)


def check_clock_class(instance):
    collectd.debug(f"{PLUGIN} check_clock_class {instance}")
    ctrl = ptpinstances[instance]
    data = {}

    data = query_pmc(instance, 'GRANDMASTER_SETTINGS_NP', query_action='GET')
    current_clock_class = data.get('clockClass', CLOCK_CLASS_248)

    # Determine the base port of the NIC from the interface
    interface = interfaces.get(ctrl.interface, None)
    if not interface:
        collectd.warning(f"{PLUGIN} {instance} Interface {ctrl.interface} not found")
        return
    base_port = get_base_port(ctrl.interface)
    collectd.info("%s check_clock_class %s ctrl.interface=%s base_port=%s"
                  % (PLUGIN, instance, ctrl.interface, base_port))
    # Integrated Granite Rapid-D and Connorsville (E830) NICs are directly
    # connected to an external DPLL, hence they are always primary.
    primary_nic = None
    if interface.get_family() in ['Granite Rapid-D', 'Connorsville']:
        primary_nic = base_port
    else:
        primary_nic = ts2phc_source_interfaces.get(base_port, None)

    if not primary_nic:
        collectd.warning("%s Instance %s has no time source" %
                         (PLUGIN, instance))
        return

    mapped_ts2phc_instance = ts2phc_instance_map.get(base_port, None)
    mapped_ts2phc_service = (
        PTP_INSTANCE_TYPE_TS2PHC + "@" + mapped_ts2phc_instance + ".service"
    )
    is_ts2phc_running = is_service_running(mapped_ts2phc_service)
    if not is_ts2phc_running:
        collectd.info(
            "%s PTP service %s is not running" % (
                PLUGIN, mapped_ts2phc_service)
        )
        if not is_local_gm(instance):
            collectd.info(
                "%s Instance %s is not local GM, clock-class will be updated by PTP source"
                % (PLUGIN, instance)
            )
            return

    pin = None
    state = CLOCK_STATE_INVALID
    instance_type = PTP_INSTANCE_TYPE_CLOCK
    ho_timer_interface = base_port
    if primary_nic == base_port:
        # We have the primary NIC
        state, _ = get_dpll_state(base_port)
        # Don't override instance_type for Connorsville NICs,
        # because they are configured in clock instance.
        if interface.get_family() != 'Connorsville':
            instance_type = PTP_INSTANCE_TYPE_TS2PHC
        collectd.info(f"{PLUGIN} {instance} Primary device {base_port} "
                      f"status {state}")
    else:
        # We have a secondary NIC
        state, pin = get_dpll_state(base_port)
        if state not in [CLOCK_STATE_INVALID, CLOCK_STATE_UNLOCKED, CLOCK_STATE_HOLDOVER] \
           and pin and pin.pin_type == PinType.EXT:
            # If the base NIC cgu shows a valid lock state and pin type is external,
            # check the status of the primary_nic GNSS connection
            state, _ = get_dpll_state(primary_nic)
            collectd.info(f"{PLUGIN} {instance} Secondary device {base_port} "
                          f"is locked to an external source, checking primary "
                          f"{primary_nic}. Primary status is {state}")
            instance_type = PTP_INSTANCE_TYPE_TS2PHC
            ho_timer_interface = primary_nic

    time_traceable = False
    frequency_traceable = False
    current_utc_offset_valid = False
    new_clock_class = current_clock_class
    if is_ts2phc_running:
        ctrl.ptp4l_prc_state = state
    else:
        # When ts2phc is not running, the clock is effectively in freerun
        # regardless of DPLL hardware state. Setting prc_state to UNLOCKED
        # ensures handle_ptp4l_g8275_fields() applies degraded clockAccuracy
        # (0xFE) and offsetScaledLogVariance (0xFFFF) per G.8275.1 Table V.2.
        ctrl.ptp4l_prc_state = CLOCK_STATE_UNLOCKED
    # A DPLL that has failed over to a SyncE recovered-clock pin after GNSS
    # loss still reports LOCKED/LOCKED_AND_HOLDOVER at the hardware level, but
    # the T-GM has lost its time/phase reference. get_dpll_state() already
    # reinterprets that case as HOLDOVER (single source of truth), so here we
    # only need to know WHETHER this holdover is the SyncE-only kind -- it
    # determines frequencyTraceable (a SyncE-disciplined clock stays traceable
    # to a Category-1 physical-layer frequency source). Derive it from the
    # predicate directly rather than from the (already-overridden) state.
    synce_freq_holdover = (
        is_ts2phc_running
        and state == CLOCK_STATE_HOLDOVER
        and _is_synce_only_frequency_holdover(primary_nic)
    )
    if (is_ts2phc_running
            and state in [CLOCK_STATE_LOCKED, CLOCK_STATE_LOCKED_HO_ACQ]):
        new_clock_class = CLOCK_CLASS_6
        time_traceable = True
        frequency_traceable = True
        current_utc_offset_valid = True
    elif is_ts2phc_running and state == CLOCK_STATE_HOLDOVER:
        # Time holdover per G.8275.1. get_dpll_state() maps both a genuine
        # DPLL holdover and a SyncE-only frequency holdover to HOLDOVER.
        # Within the holdover specification the T-GM advertises clockClass 7;
        # once the holdover timer expires it degrades to 140.
        #
        # frequencyTraceable differs by kind: a SyncE-disciplined clock
        # remains traceable to a physical-layer (Category-1) frequency source,
        # so frequencyTraceable stays TRUE while in spec; a plain DPLL holdover
        # is likewise treated as frequency-traceable within spec here.
        new_clock_class = CLOCK_CLASS_7
        time_traceable = True
        frequency_traceable = True
        current_utc_offset_valid = True
        holdover_timestamp = None
        # For the SyncE path the DPLL is "locked" at the hardware level, so a
        # holdover timestamp may not have been seeded by the alarm path yet
        # this cycle; seed it now so the 7 -> 140 (out-of-spec) transition can
        # run on subsequent cycles.
        if synce_freq_holdover:
            for _key, _ctrl_obj in ptpinstances.items():
                if _ctrl_obj.instance_type == instance_type:
                    if (ho_timer_interface not in _ctrl_obj.holdover_timestamp
                            or not _ctrl_obj.holdover_timestamp[
                                ho_timer_interface]):
                        _ctrl_obj.holdover_timestamp[ho_timer_interface] = \
                            timeutils.utcnow()
                    break
        # Get the holdover timestamp of the clock/ts2phc instance
        for key, ctrl_obj in ptpinstances.items():
            if ctrl_obj.instance_type == instance_type:
                holdover_timestamp = ctrl_obj.holdover_timestamp.get(ho_timer_interface, None)
                if holdover_timestamp:
                    collectd.debug(f"{PLUGIN} check_clock_class:"
                                   f"holdover_timestamp: {holdover_timestamp}")
                    # found the holdover timestamp, no need to continue searching
                    break
                collectd.warning(f"{PLUGIN} No holdover timestamp found for "
                                 f"{key}: {ho_timer_interface}")

        # If it is in holdover more than the holdover spec threshold,
        # set clock class to 140
        if holdover_timestamp:
            delta = timeutils.delta_seconds(holdover_timestamp,
                                            timeutils.utcnow())
            collectd.info(
                f"{PLUGIN} {instance} holdover timer: {delta} seconds"
                f" holdover_seconds: {ctrl.monitoring_parameters['holdover_seconds']}"
                f" source {key} holdover_seconds:"
                f" {ctrl_obj.monitoring_parameters['holdover_seconds']}")
            # holdover expiration dependes upon minimum of ptp4l instance
            # or source ts2phc/clock instance's holdover_seconds
            if delta > min(
                ctrl.monitoring_parameters["holdover_seconds"],
                ctrl_obj.monitoring_parameters["holdover_seconds"]
            ):
                new_clock_class = CLOCK_CLASS_140
                time_traceable = False
                current_utc_offset_valid = False
                # Per G.8275.1 Table 2 the 7 -> 140/150/160 ladder tracks the
                # TIME-holdover budget only. A SyncE-only holdover remains
                # traceable to a Category-1 physical-layer frequency source, so
                # frequencyTraceable stays TRUE at 140 and only drops to FALSE
                # (clockClass 248) on loss of the frequency reference. A plain
                # DPLL holdover has no such physical-layer source once the
                # holdover spec is exceeded, so it drops frequencyTraceable.
                frequency_traceable = bool(synce_freq_holdover)
        else:
            # holdover_timestamp None means, source is on derived holdover-unstable state,
            # this is treated as unlocked.
            collectd.info(
                f"{PLUGIN} {instance} new clock class: {CLOCK_CLASS_248}, as"
                f" no holdover timestamp found for instance_type: {instance_type} and"
                f" interface: {ho_timer_interface}"
            )
            new_clock_class = CLOCK_CLASS_248
            time_traceable = False
            frequency_traceable = False
            current_utc_offset_valid = False

    else:
        new_clock_class = CLOCK_CLASS_248

    # cc6 / extended passthrough: when the node is locked to the PTP backhaul
    # and this leader's PHC is provably DRIVE-disciplined to it, advertise the
    # upstream GM's dataset (clockClass + clockAccuracy + offsetScaledLogVariance)
    # instead of the local holdover ladder computed above (G.8275.1 Table 2
    # NOTE 3). Gated per-leader (toggle + not-locally-GNSS-locked + backhaul-
    # really-locked + DRIVE custody); fail-safe returns None and leaves the
    # local decision untouched.
    local_gnss_locked = _local_gnss_locked(is_ts2phc_running, state)
    # Any DPLL relock -- including a GNSS relock (not just a backhaul re-lock) --
    # ends the current holdover episode. Clear the T-BC holdover timestamp and
    # the latched parent class now, so a subsequent backhaul loss restarts the
    # 135 -> 165 ladder from within-spec instead of inheriting a stale aged
    # timestamp and an already-out-of-spec parent class. With GNSS primary
    # the backhaul is never restored between holdover cycles -- GNSS relocks --
    # so this is the only place the clear runs on that path.
    if local_gnss_locked:
        if ctrl.holdover_timestamp.get(ho_timer_interface):
            collectd.info(
                "%s %s GNSS relock: clearing T-BC holdover timestamp and "
                "latched parent class (ladder restarts at 135 on next loss)"
                % (PLUGIN, instance))
        ctrl.holdover_timestamp[ho_timer_interface] = None
        ctrl.ptp4l_parent_pre_loss_class = None
    forwarded = _cc6_passthrough_class(ctrl, base_port,
                                       local_gnss_locked=local_gnss_locked,
                                       instance=instance)
    # Record what (if anything) we are relaying THIS poll so the subsequent
    # handle_ptp4l_g8275_fields() writer composes with this decision instead of
    # clobbering the relayed accuracy/OSLV from its local prc_state bucket
    # (two-writer / malformed-pair fix). Reset every poll.
    # A free-running (248) parent is only relayed once it has been seen on
    # FREERUN_RELAY_CONFIRM_POLLS consecutive polls; until then keep advertising
    # what is advertised (a restarting GM briefly sends 248).
    freerun_pending = False
    if (forwarded is not None
            and forwarded['clockClass'] in CLOCKCLASS_FREERUN_FORWARDABLE):
        ctrl.ptp4l_freerun_parent_polls += 1
        if ctrl.ptp4l_freerun_parent_polls < FREERUN_RELAY_CONFIRM_POLLS:
            collectd.info(
                "%s %s backhaul parent clockClass %s seen on %d of %d polls: "
                "not relaying yet"
                % (PLUGIN, instance, forwarded['clockClass'],
                   ctrl.ptp4l_freerun_parent_polls,
                   FREERUN_RELAY_CONFIRM_POLLS))
            freerun_pending = True
            forwarded = None
    else:
        ctrl.ptp4l_freerun_parent_polls = 0
    ctrl.ptp4l_relayed_triple = forwarded
    if forwarded is not None:
        forwarded_clock_class = forwarded['clockClass']
        if forwarded_clock_class != new_clock_class:
            collectd.info(
                "%s %s cc6 passthrough: advertising backhaul GM dataset "
                "clockClass=%s clockAccuracy=%s offsetScaledLogVariance=%s "
                "(local clockClass would be %s)"
                % (PLUGIN, instance, forwarded_clock_class,
                   forwarded['clockAccuracy'],
                   forwarded['offsetScaledLogVariance'], new_clock_class))
        new_clock_class = forwarded_clock_class
        # Latch the genuine PARENT class while we are still relaying it, so that
        # when the backhaul is later lost the T-BC holdover ladder gates 135-vs-
        # 165 on the real pre-loss parent class rather than on this leader's own
        # last-advertised (possibly already-165) class.
        ctrl.ptp4l_parent_pre_loss_class = forwarded_clock_class
        data['clockAccuracy'] = forwarded['clockAccuracy']
        data['offsetScaledLogVariance'] = forwarded['offsetScaledLogVariance']
        # Traceability flags follow G.8275.1 Table 2 for the forwarded class
        # (Table 2 NOTE 3: a T-BC reflects the parent's traceability). A locked
        # class (6..127) is time/frequency-traceable; the extended out-of-spec
        # classes are time-NON-traceable (PRTC time traceability lost) with
        # frequencyTraceable per Table 2 (140 TRUE, 150/160/165 FALSE). This
        # matches the local holdover ladder, which already sets timeTraceable
        # FALSE at cc140.
        traceability = CLOCKCLASS_EXTENDED_TRACEABILITY.get(
            forwarded_clock_class,
            {'timeTraceable': True, 'frequencyTraceable': True})
        time_traceable = traceability['timeTraceable']
        frequency_traceable = traceability['frequencyTraceable']
        # timeTraceable MIRRORS the parent when the backhaul reports it, for the
        # same reason as frequencyTraceable below; Table 2 is the fallback.
        if forwarded.get('timeTraceable') is not None:
            time_traceable = bool(forwarded['timeTraceable'])
        # frequencyTraceable MIRRORS the parent when the backhaul reports it
        # (G.8275.1 clause 6.4 NOTE 3 / Table V.3 locked mode). The Table 2
        # value above is only the fallback: a GM that advertises cc140 without
        # a Category-1 frequency source sends frequencyTraceable FALSE, and
        # this leader must relay that rather than assert its own TRUE.
        if forwarded.get('frequencyTraceable') is not None:
            frequency_traceable = bool(forwarded['frequencyTraceable'])
        # currentUtcOffsetValid now MIRRORS the backhaul receiver rather than
        # being forced true. Forcing it true paired a relayed cc140 (with
        # clockAccuracy 0xfe / OSLV 0xffff -- unknown/worst-case) against
        # currentUtcOffsetValid=1, an internally inconsistent announced
        # dataset. Relaying the backhaul's own value keeps the advertised
        # dataset self-consistent.
        current_utc_offset_valid = bool(
            forwarded.get('currentUtcOffsetValid', 0))
        # Backhaul is really locked again: clear any T-BC holdover timestamp
        # seeded by a prior backhaul loss, so the next loss restarts the
        # 135 -> 165 ladder from within-spec instead of a stale elapsed time.
        ctrl.holdover_timestamp[ho_timer_interface] = None
    else:
        # Passthrough declined. If it declined because the backhaul parent was
        # genuinely LOST while this backhaul-sourced leader's DPLL is holding
        # over, advertise the T-BC holdover ladder (135 -> 165) rather than the
        # free-run 248 the local ladder above would otherwise leave. Returns
        # None for every other decline reason (toggle off, not a dpll-mgr host,
        # no custody, genuine free-run), leaving new_clock_class untouched.
        backhaul_holdover = _backhaul_holdover_clock_class(
            ctrl, base_port, ho_timer_interface, instance=instance)
        if backhaul_holdover is not None:
            bh_class, bh_time_traceable, bh_freq_traceable = backhaul_holdover
            if bh_class != new_clock_class:
                collectd.info(
                    "%s %s backhaul lost, DPLL holdover: advertising T-BC "
                    "holdover clockClass %s (local would be %s)"
                    % (PLUGIN, instance, bh_class, new_clock_class))
            new_clock_class = bh_class
            time_traceable = bh_time_traceable
            frequency_traceable = bh_freq_traceable
            current_utc_offset_valid = False

    if freerun_pending:
        new_clock_class = current_clock_class
        # Keep the announce fields of the held class as well (see below).
        ctrl.ptp4l_reselect_hold = True

    # DPLL reference switch: while the PPS DPLL is locking another live
    # time reference it reports HOLDOVER for ~10-12 s.
    # Keep what is already advertised (class and, via ptp4l_reselect_hold, the
    # announce fields) instead of whatever degraded class the HOLDOVER state
    # produced above (135 from the backhaul ladder, or 248 from the local path
    # when no holdover timestamp exists). Bounded by
    # DPLL_REF_SWITCH_HOLD_MAX_SECONDS. A relayed backhaul class is never held:
    # it is the live parent's class, not a degraded value from the DPLL state.
    if new_clock_class == current_clock_class:
        # Nothing degraded to hold back: end any tracked switch episode so the
        # next switch starts its hold bound from zero.
        ctrl.ptp4l_ref_switch_since = None
    elif forwarded is None and _reference_switch_hold(
            ctrl, instance, base_port, cached_state=state):
        new_clock_class = current_clock_class
        ctrl.ptp4l_reselect_hold = True

    # While relaying, the traceability flags follow the backhaul GM and can
    # change without a clockClass change; write them when they do.
    relayed_flags = None
    if forwarded is not None:
        relayed_flags = (str(new_clock_class), int(time_traceable),
                         int(frequency_traceable),
                         int(current_utc_offset_valid))
    flags_changed = (relayed_flags is not None
                     and relayed_flags != ctrl.ptp4l_relayed_flags)

    if (current_clock_class != new_clock_class or flags_changed) and (
        not is_ts2phc_running or state != CLOCK_STATE_INVALID
    ):
        # Set clockClass and timeTraceable
        data['clockClass'] = new_clock_class
        data['timeTraceable'] = int(time_traceable)
        data['frequencyTraceable'] = int(frequency_traceable)
        data['currentUtcOffsetValid'] = int(current_utc_offset_valid)
        write_ptp4l_gm_fields(instance, data)
        ctrl.ptp4l_relayed_flags = relayed_flags
    elif relayed_flags is None and not freerun_pending:
        ctrl.ptp4l_relayed_flags = None

    # Workaround for buggy linuxptp ptp4l parent_data_set in T-GM
    workaround_for_stale_parent_data_set(
        instance,
        current_clock_class,
        new_clock_class
    )


def _resolve_reference_derived_roles():
    """Resolve reference/derived roles for all ptp4l instances sharing a base_port.

    Called before the main processing loop each cycle. Once roles are locked
    (permanent), reorders ordered_instances so derived instances follow their
    reference, ensuring reference writes GM settings before derived reads them.
    """
    needs_reorder = False
    for instance_name, ctrl in list(ordered_instances.items()):
        if ctrl.instance_type != PTP_INSTANCE_TYPE_PTP4L:
            continue
        if ctrl.is_derived_instance is not None:
            continue  # already locked
        base_port = get_base_port(ctrl.interface)
        if not base_port or len(base_port_to_ptp4l_instances.get(base_port, [])) < 2:
            continue
        if _try_lock_reference_derived(instance_name, ctrl, base_port):
            needs_reorder = True

    if needs_reorder:
        reordered = OrderedDict()
        derived_instances = []
        for name, ctrl in ordered_instances.items():
            if ctrl.is_derived_instance:
                derived_instances.append((name, ctrl))
            else:
                reordered[name] = ctrl
        for name, ctrl in derived_instances:
            reordered[name] = ctrl
        ordered_instances.clear()
        ordered_instances.update(reordered)
        collectd.info(
            f"{PLUGIN} Reordered instances: {list(ordered_instances.keys())}")


def _lock_derived_instance(instance, ctrl, reference_instance):
    """Lock this instance as derived, with reference_instance as its reference.

    Once locked, the role never changes for the ptp4l instance lifecycle.

    An instance is NEVER derived-locked off the dpll-mgr backhaul. The
    reference/derived mechanism assumes the siblings sharing a base_port are the
    same logical clock at different domainNumbers (e.g. PTS domain 44 + FTS
    domain 24 on one E825), so the derived copies the reference's clock quality.
    That holds for same-source siblings — including a detached downstream PTP GM
    that shares a NIC with its upstream PTP instance (no ts2phc): there the
    downstream is a local GM but still rides the same shared PHC, so forwarding
    is correct and must NOT be blocked.

    It is FALSE only in the GNR-D hybrid case where the dpll-mgr backhaul T-BC
    (ptp_bh) and an independently GNSS-disciplined fronthaul T-GM happen to share
    a NIC base_port. There the fronthaul's time source (its own GNSS) is
    different from the backhaul reference's (upstream PTP), so copying the
    backhaul's clockClass (e.g. 248) onto the GNSS-locked fronthaul is wrong.

    dpll-mgr config arbitrates this precisely: _dpll_mgr_backhaul_instance is the
    ptp_bh backhaul ptp4l instance (set by read_dpll_mgr_config, which runs
    before role resolution). If the proposed reference IS that backhaul and the
    instance being locked is not itself the dpll-mgr backhaul, refuse — the
    fronthaul is an independent T-GM, not a follower of the backhaul. Refusing
    leaves its role unresolved (None) so it keeps running its own
    check_clock_class and advertises its own GNSS clockClass (cc6).

    This guard is inert off a dpll-mgr node (_dpll_mgr_backhaul_instance is None),
    so the PTS/FTS and detached-downstream-GM cases are completely unaffected.
    """
    # Reference IS the dpll-mgr backhaul and this sibling is NOT itself a
    # dpll-mgr backhaul -> this is the GNR-D hybrid case: an independent GNSS
    # T-GM being enslaved by the backhaul. Refuse. The authoritative "is this a
    # backhaul" signal is is_managed_by_dpll_mgr, which read_dpll_mgr_config()
    # sets only for a ptp_bh backhaul instance (never a fronthaul/ts2phc
    # sibling). We key the sibling test on that flag rather than on
    # instance != _dpll_mgr_backhaul_instance (a single global that holds just
    # one backhaul name) so the guard stays correct even if a config ever
    # defines more than one ptp_bh-managed instance.
    if (_dpll_mgr_backhaul_instance is not None
            and reference_instance == _dpll_mgr_backhaul_instance
            and not ctrl.is_managed_by_dpll_mgr):
        collectd.info(f"{PLUGIN} Instance {instance} is independent of the "
                      f"dpll-mgr backhaul {reference_instance}; not locking as "
                      f"derived (hybrid GNSS T-GM sharing backhaul base_port)")
        return
    ctrl.is_derived_instance = True
    ctrl.reference_ptp4l_instance = reference_instance
    collectd.info(f"{PLUGIN} Instance {instance} locked as derived "
                  f"(reference: {reference_instance})")


def _try_lock_reference_derived(instance, ctrl, base_port):
    """Attempt to lock reference/derived roles for instances sharing base_port.

    Called at runtime. Locks roles on first observation of a slave port
    on any sibling, or ts2phc port ownership (ptp4l instance's interface
    listed in ts2phc config). Once locked, never re-evaluated.

    Returns True if this instance is confirmed derived (locked or just locked now).
    Returns False if this instance is reference or roles not yet determined.
    """
    if ctrl.is_derived_instance is True:
        return True
    if ctrl.is_derived_instance is False:
        return False

    # is_derived_instance is None — not yet determined
    siblings = base_port_to_ptp4l_instances.get(base_port, [])
    if len(siblings) < 2:
        ctrl.is_derived_instance = False
        return False

    # Check if I have a slave port — if so, I am reference
    my_port_data = query_pmc_indexed(instance, 'PORT_DATA_SET', query_action='GET')
    if my_port_data and any(
        pds.get('portState') == 'SLAVE'
        for pds in my_port_data.values()
        if len(pds) >= 10
    ):
        ctrl.is_derived_instance = False
        # Lock siblings as derived
        for sibling in siblings:
            if sibling == instance:
                continue
            sibling_ctrl = ptpinstances.get(sibling)
            if sibling_ctrl and sibling_ctrl.is_derived_instance is None:
                _lock_derived_instance(sibling, sibling_ctrl, instance)
        ptp4l_instance_map[base_port] = instance
        collectd.info(f"{PLUGIN} Instance {instance} locked as reference "
                      f"(has slave port, base_port {base_port})")
        return False

    # Check if any sibling has a slave port — if so, I am derived
    for sibling in siblings:
        if sibling == instance:
            continue
        sibling_ctrl = ptpinstances.get(sibling)
        if not sibling_ctrl:
            continue
        sibling_port_data = query_pmc_indexed(
            sibling, 'PORT_DATA_SET', query_action='GET')
        if sibling_port_data and any(
            pds.get('portState') == 'SLAVE'
            for pds in sibling_port_data.values()
            if len(pds) >= 10
        ):
            # Lock the sibling as reference
            if sibling_ctrl.is_derived_instance is None:
                sibling_ctrl.is_derived_instance = False
                ptp4l_instance_map[base_port] = sibling
                collectd.info(f"{PLUGIN} Instance {sibling} locked as reference "
                              f"(has slave port, base_port {base_port})")
            # Lock all other siblings as derived
            for other in siblings:
                if other == sibling:
                    continue
                other_ctrl = ptpinstances.get(other)
                if other_ctrl and other_ctrl.is_derived_instance is None:
                    _lock_derived_instance(other, other_ctrl, sibling)
            # Report whether THIS instance actually became derived.
            # _lock_derived_instance refuses to derive-lock a local GM, so an
            # independently GNSS-disciplined T-GM sharing this base_port stays
            # unresolved (None) rather than derived — do not report it derived.
            return ctrl.is_derived_instance is True

    # Check if I own a port listed in ts2phc config — if so, I am reference
    ts2phc_instance_name = ts2phc_instance_map.get(base_port, None)
    if ts2phc_instance_name:
        ts2phc_ctrl = ptpinstances.get(ts2phc_instance_name)
        if ts2phc_ctrl and ts2phc_ctrl.timing_instance:
            ts2phc_interfaces = ts2phc_ctrl.timing_instance.interfaces
            if ctrl.timing_instance.interfaces & ts2phc_interfaces:
                ctrl.is_derived_instance = False
                # Lock siblings as derived
                for sibling in siblings:
                    if sibling == instance:
                        continue
                    sibling_ctrl = ptpinstances.get(sibling)
                    if sibling_ctrl and sibling_ctrl.is_derived_instance is None:
                        _lock_derived_instance(sibling, sibling_ctrl, instance)
                ptp4l_instance_map[base_port] = instance
                collectd.info(f"{PLUGIN} Instance {instance} locked as reference "
                              f"(owns ts2phc port, base_port {base_port})")
                return False

            # Check if any sibling owns a port in ts2phc config — if so, I am derived
            for sibling in siblings:
                if sibling == instance:
                    continue
                sibling_ctrl = ptpinstances.get(sibling)
                if not sibling_ctrl or not sibling_ctrl.timing_instance:
                    continue
                if sibling_ctrl.timing_instance.interfaces & ts2phc_interfaces:
                    # Lock the sibling as reference
                    if sibling_ctrl.is_derived_instance is None:
                        sibling_ctrl.is_derived_instance = False
                        ptp4l_instance_map[base_port] = sibling
                        collectd.info(f"{PLUGIN} Instance {sibling} locked as reference "
                                      f"(owns ts2phc port, base_port {base_port})")
                    # Lock all other siblings as derived
                    for other in siblings:
                        if other == sibling:
                            continue
                        other_ctrl = ptpinstances.get(other)
                        if other_ctrl and other_ctrl.is_derived_instance is None:
                            _lock_derived_instance(other, other_ctrl, sibling)
                    # Report whether THIS instance actually became derived
                    # (a local GM is refused by _lock_derived_instance).
                    return ctrl.is_derived_instance is True

    # No slave port observed yet on any sibling — defer
    return False


def process_ptp4l_derived(instance):
    """Forward clock quality from reference ptp4l instance to derived instance.

    Used when two ptp4l instances share the same base_port/PHC with different
    domainNumbers (e.g., PTS domain 44 and FTS domain 24 on same E825 NIC).
    The derived instance's PHC is already disciplined (same hardware clock),
    but clock quality parameters must be forwarded from the reference.
    Since both instances share the same physical clock, holdover state is
    already resolved by the reference — derived simply copies its properties.
    """
    collectd.debug(f"{PLUGIN} process_ptp4l_derived {instance}")
    ctrl = ptpinstances[instance]
    reference_instance = ctrl.reference_ptp4l_instance

    if not reference_instance:
        return

    reference_ctrl = ptpinstances.get(reference_instance)
    if not reference_ctrl:
        collectd.info(f"{PLUGIN} {instance} reference instance "
                      f"{reference_instance} not found")
        return

    # Query reference's parent data set and time properties
    reference_parent_data = query_pmc(reference_instance,
                                      'PARENT_DATA_SET',
                                      query_action='GET')
    if len(reference_parent_data) < 10:
        collectd.info(f"{PLUGIN} failed to query reference {reference_instance} "
                      f"parent data, response: {reference_parent_data}")
        return

    reference_time_properties = query_pmc(reference_instance,
                                          'TIME_PROPERTIES_DATA_SET',
                                          query_action='GET')
    if len(reference_time_properties) < 8:
        collectd.info(f"{PLUGIN} failed to query reference {reference_instance} "
                      f"time properties, response: {reference_time_properties}")
        return

    current_data = query_pmc(instance,
                             'GRANDMASTER_SETTINGS_NP',
                             query_action='GET')
    if len(current_data) < 11:
        collectd.info(f"{PLUGIN} failed to query {instance} GM settings NP, "
                      f"response: {current_data}")
        return

    # Build new GM data directly from reference's clock properties.
    # Same PHC — holdover state already resolved by reference instance.
    new_data = {}
    if 'gm.ClockClass' in reference_parent_data:
        new_data['clockClass'] = reference_parent_data['gm.ClockClass']
    if 'gm.ClockAccuracy' in reference_parent_data:
        new_data['clockAccuracy'] = reference_parent_data['gm.ClockAccuracy']
    if 'gm.OffsetScaledLogVariance' in reference_parent_data:
        new_data['offsetScaledLogVariance'] = \
            reference_parent_data['gm.OffsetScaledLogVariance']
    if 'currentUtcOffset' in reference_time_properties:
        new_data['currentUtcOffset'] = \
            reference_time_properties['currentUtcOffset']
    if 'leap61' in current_data:
        new_data['leap61'] = current_data['leap61']
    if 'leap59' in current_data:
        new_data['leap59'] = current_data['leap59']
    if 'currentUtcOffsetValid' in reference_time_properties:
        new_data['currentUtcOffsetValid'] = \
            reference_time_properties['currentUtcOffsetValid']
    if 'ptpTimescale' in reference_time_properties:
        new_data['ptpTimescale'] = reference_time_properties['ptpTimescale']
    if 'timeTraceable' in reference_time_properties:
        new_data['timeTraceable'] = \
            reference_time_properties['timeTraceable']
    if 'frequencyTraceable' in reference_time_properties:
        new_data['frequencyTraceable'] = \
            reference_time_properties['frequencyTraceable']
    if 'timeSource' in reference_time_properties:
        new_data['timeSource'] = reference_time_properties['timeSource']

    # Write updated GM settings if changed
    fields = ['clockClass', 'clockAccuracy', 'offsetScaledLogVariance',
              'currentUtcOffset', 'currentUtcOffsetValid', 'ptpTimescale',
              'timeTraceable', 'frequencyTraceable', 'timeSource']
    if any(new_data.get(field) != current_data.get(field) for field in fields):
        write_ptp4l_gm_fields(instance, new_data)


def process_ptp_bc(instance):
    collectd.debug(f"{PLUGIN} process_ptp_bc {instance}")
    ctrl = ptpinstances[instance]

    # Get the PTP instance name current clock source of phc2sys.
    upstream_instance = None
    if phc2sys_source:
        upstream_instance = ptp4l_instance_map.get(phc2sys_source, None)
        if not upstream_instance:
            upstream_instance = ptp4l_instance_map.get(
                get_base_port(phc2sys_source),
                None)
    collectd.debug(f"{PLUGIN} phc2sys source is {phc2sys_source} "
                   f"and ptp instance connected to GM is {upstream_instance}")
    if not upstream_instance:
        return

    # The phc2sys must be configured to synchronize a PHC to system clock.
    # If the phc2sys destination option (-c argument) is not provided,
    # by default it is set CLOCK_REALTIME.
    # Skip if the configured destination is not CLOCK_REALTIME.
    collectd.debug(f"{PLUGIN} phc2sys sink is {phc2sys_sink}")
    if phc2sys_sink and phc2sys_sink != "CLOCK_REALTIME":
        return

    # Skip if this PTP instance is the one connected to GM,
    # the upstream PTP instance
    if instance == upstream_instance:
        return

    # The PTP domain number must match to forward the GM status.
    # Skip if this PTP instance's domain is different than the upstream instance.
    domain = ctrl.timing_instance.config["global"].get("domainNumber", 0)
    upstream_domain = ctrl.timing_instance.config["global"].get("domainNumber", 0)
    collectd.debug(f"{PLUGIN} ptp4l {instance} has domain {domain} "
                   f"and {upstream_instance} has domain {upstream_domain}")
    if domain != upstream_domain:
        return

    # Check if the upstream ptp4l service (connected to the GM) is running.
    # When the upstream ptp4l service is stopped, its pmc UDS socket is gone
    # so it can no longer be polled and it stops announcing a clock class.
    # In that case the last clock class polled from upstream is stale and the
    # downstream instances must not keep advertising it (e.g. clockClass 6).
    # Treat the upstream ptp4l being down the same as the disciplining source
    # being lost: degrade the downstream PTP status through holdover (if
    # previously locked) and then to holdover expired when the holdover timer
    # expires.
    upstream_ptp4l_service = (
        PTP_INSTANCE_TYPE_PTP4L + "@" + upstream_instance + ".service"
    )
    is_upstream_ptp4l_running = is_service_running(upstream_ptp4l_service)

    # Check if the ts2phc service disciplining this instance is running.
    # If ts2phc is not running, degrade downstream PTP status through
    # holdover (if previously locked) and then to holdover expired when
    # the holdover timer expires.
    base_port = get_base_port(ctrl.interface)
    mapped_ts2phc_instance = ts2phc_instance_map.get(base_port, None)
    mapped_ts2phc_service = None
    is_ts2phc_running = True
    if mapped_ts2phc_instance:
        mapped_ts2phc_service = (
            PTP_INSTANCE_TYPE_TS2PHC + "@" + mapped_ts2phc_instance + ".service"
        )
        is_ts2phc_running = is_service_running(mapped_ts2phc_service)

    if not is_ts2phc_running or not is_upstream_ptp4l_running:
        if not is_ts2phc_running:
            collectd.info(
                f"{PLUGIN} process_ptp_bc: ts2phc service "
                f"{mapped_ts2phc_service} is not running, "
                f"degrading downstream PTP status for {instance}")
        if not is_upstream_ptp4l_running:
            collectd.info(
                f"{PLUGIN} process_ptp_bc: upstream ptp4l service "
                f"{upstream_ptp4l_service} is not running, "
                f"degrading downstream PTP status for {instance}")

        previous_state = ctrl.ptp4l_ptp_source_state
        # Determine degraded state based on previous state.
        # Transition to holdover only from locked.
        # In holdover, verify holdover timer.
        # Once holdover has expired, remain in holdover expired.
        # Once unlocked, remain in unlocked (free-run).
        if previous_state == CLOCK_STATE_LOCKED:
            state = CLOCK_STATE_HOLDOVER
        else:
            state = previous_state

        current_data = query_pmc(instance,
                                 'GRANDMASTER_SETTINGS_NP',
                                 query_action='GET')
        if len(current_data) < 11:
            collectd.info(f"{PLUGIN} failed to query current GM settings NP, "
                          f"response: {current_data}")
            return
        new_data = dict(current_data)
        new_clock_class = None
        new_clock_accuracy = None
        new_offset_scaled = None
        new_time_traceable = None
        new_freq_traceable = None
        new_time_source = None

        if state == CLOCK_STATE_HOLDOVER:
            # Initialize holdover timestamp if not already set
            if (
                ctrl.interface not in ctrl.holdover_timestamp or
                not ctrl.holdover_timestamp[ctrl.interface]
            ):
                ctrl.holdover_timestamp[ctrl.interface] = timeutils.utcnow()
                collectd.info(
                    f"{PLUGIN} Holdover timestamp for {instance} "
                    f"PHC {ctrl.interface}: "
                    f"{ctrl.holdover_timestamp[ctrl.interface]}")

            # Check if holdover timer has expired
            delta = timeutils.delta_seconds(
                ctrl.holdover_timestamp[ctrl.interface],
                timeutils.utcnow(),
            )
            if delta <= ctrl.monitoring_parameters['holdover_seconds']:
                # T-BC in holdover, within holdover specification
                new_clock_class = CLOCK_CLASS_135
                new_clock_accuracy = '0xfe'
                new_offset_scaled = '0xffff'
                new_time_traceable = '1'
                new_freq_traceable = '0'
                new_time_source = '0xa0'
            else:
                # Holdover expired
                state = CLOCK_STATE_HOLDOVER_EXPIRED
                new_clock_class = CLOCK_CLASS_165
                new_clock_accuracy = '0xfe'
                new_offset_scaled = '0xffff'
                new_time_traceable = '0'
                new_freq_traceable = '0'
                new_time_source = '0xa0'

        ctrl.ptp4l_ptp_source_state = state
        if new_clock_class is not None:
            new_data['clockClass'] = new_clock_class
        if new_clock_accuracy is not None:
            new_data['clockAccuracy'] = new_clock_accuracy
        if new_offset_scaled is not None:
            new_data['offsetScaledLogVariance'] = new_offset_scaled
        if new_time_traceable is not None:
            new_data['timeTraceable'] = new_time_traceable
        if new_freq_traceable is not None:
            new_data['frequencyTraceable'] = new_freq_traceable
        if new_time_source is not None:
            new_data['timeSource'] = new_time_source

        fields = ['clockClass',
                  'clockAccuracy',
                  'offsetScaledLogVariance',
                  'currentUtcOffset',
                  'currentUtcOffsetValid',
                  'ptpTimescale',
                  'timeTraceable',
                  'frequencyTraceable',
                  'timeSource']
        if any(new_data[field] != current_data[field]
               for field in fields):
            write_ptp4l_gm_fields(instance, new_data)
        return

    # Query upstream's parent, time properties and port data sets, and
    # current downstream grandmaster settings.
    # To avoid status swing, if a query fails keep previous status.
    upstream_parent_data = query_pmc(upstream_instance,
                                     'PARENT_DATA_SET',
                                     query_action='GET')
    if len(upstream_parent_data) < 10:
        collectd.info(f"{PLUGIN} failed to query upstream parent data, "
                      f"response: {upstream_parent_data}")
        return

    upstream_time_properties_data = query_pmc(upstream_instance,
                                              'TIME_PROPERTIES_DATA_SET',
                                              query_action='GET')
    if len(upstream_time_properties_data) < 8:
        collectd.info(f"{PLUGIN} failed to query upstream time properties data, "
                      f"response: {upstream_time_properties_data}")
        return

    upstream_port_data_set = query_pmc_indexed(upstream_instance,
                                               'PORT_DATA_SET',
                                               query_action='GET')
    if any(len(pds) < 10 for pds in upstream_port_data_set.values()):
        collectd.info(f"{PLUGIN} failed to query upstream port data set, "
                      f"response: {upstream_port_data_set}")
        return

    current_data = query_pmc(instance,
                             'GRANDMASTER_SETTINGS_NP',
                             query_action='GET')
    if len(current_data) < 11:
        collectd.info(f"{PLUGIN} failed to query current GM settings NP, "
                      f"response: {current_data}")
        return

    # Verify if upstream ptp4l instance is locked to external GM, looking at
    # its port status.
    port_locked = any(port['portState'] == 'SLAVE'
                      for port in upstream_port_data_set.values())
    collectd.info(f"{PLUGIN} upstream ptp4l locked to T-GM? {port_locked}")

    new_data = {}
    if 'gm.ClockClass' in upstream_parent_data.keys():
        new_data['clockClass'] = upstream_parent_data['gm.ClockClass']
    if 'gm.ClockAccuracy' in upstream_parent_data.keys():
        new_data['clockAccuracy'] = upstream_parent_data['gm.ClockAccuracy']
    if 'gm.OffsetScaledLogVariance' in upstream_parent_data.keys():
        new_data['offsetScaledLogVariance'] = upstream_parent_data['gm.OffsetScaledLogVariance']
    if 'currentUtcOffset' in upstream_time_properties_data.keys():
        new_data['currentUtcOffset'] = upstream_time_properties_data['currentUtcOffset']
    if 'leap61' in current_data.keys():
        new_data['leap61'] = current_data['leap61']
    if 'leap59' in current_data.keys():
        new_data['leap59'] = current_data['leap59']
    if 'currentUtcOffsetValid' in upstream_time_properties_data.keys():
        new_data['currentUtcOffsetValid'] = upstream_time_properties_data['currentUtcOffsetValid']
    if 'ptpTimescale' in upstream_time_properties_data.keys():
        new_data['ptpTimescale'] = upstream_time_properties_data['ptpTimescale']
    if 'timeTraceable' in upstream_time_properties_data.keys():
        new_data['timeTraceable'] = upstream_time_properties_data['timeTraceable']
    if 'frequencyTraceable' in upstream_time_properties_data.keys():
        new_data['frequencyTraceable'] = upstream_time_properties_data['frequencyTraceable']
    if 'timeSource' in upstream_time_properties_data.keys():
        new_data['timeSource'] = upstream_time_properties_data['timeSource']

    # This clockclass overwrite follows T-BC rules, as this ptp-instance PHC,
    # - disciplined by generic source of ts2phc instance
    # - accompanied by upstream ptp instance with ptp source
    # - not supposed to be end of timing chain (not T-TSC)
    new_clock_class = None
    new_time_traceable = None
    new_freq_traceable = None
    previous_ptp4l_ptp_source_state = ctrl.ptp4l_ptp_source_state
    # Never port locked earlier (from startup), state stays unlocked
    state = CLOCK_STATE_UNLOCKED
    if port_locked:
        state = CLOCK_STATE_LOCKED
    elif (previous_ptp4l_ptp_source_state in [
        CLOCK_STATE_LOCKED,
        CLOCK_STATE_HOLDOVER,
        CLOCK_STATE_HOLDOVER_EXPIRED]
    ):
        state = CLOCK_STATE_HOLDOVER

    if state == CLOCK_STATE_LOCKED:
        # reset holdover_timestamp
        ctrl.holdover_timestamp[ctrl.interface] = None
    elif state == CLOCK_STATE_UNLOCKED:
        new_clock_class = CLOCK_CLASS_248
        new_time_traceable = '0'
        new_freq_traceable = '0'
    elif state == CLOCK_STATE_HOLDOVER:
        # Upstream PTP4l port not locked to remote GM, and transitioned from locked/holdover to
        # holdover
        # Check local holdover state - T-BC maintains its own holdover timer
        #
        # If there is no entry for the current interface,
        # create it and initialize
        if (
            ctrl.interface not in ctrl.holdover_timestamp or
            not ctrl.holdover_timestamp[ctrl.interface]
        ):
            upstream_ctrl = ptpinstances[upstream_instance]
            upstream_holdover_timestamp = upstream_ctrl.holdover_timestamp.get(
                upstream_ctrl.interface, None
            )
            if upstream_holdover_timestamp:
                # copy upstream ptp4l holdover timestamp in case of presence
                ctrl.holdover_timestamp[ctrl.interface] = upstream_holdover_timestamp
            else:
                ctrl.holdover_timestamp[ctrl.interface] = timeutils.utcnow()
            collectd.info(f"{PLUGIN} Holdover timestamp for {instance} PHC {ctrl.interface}: "
                          f"{ctrl.holdover_timestamp[ctrl.interface]}")

        # Check if this T-BC is within or out of holdover spec
        delta = timeutils.delta_seconds(
            ctrl.holdover_timestamp[ctrl.interface],
            timeutils.utcnow(),
        )
        if delta <= ctrl.monitoring_parameters['holdover_seconds']:
            # T-BC in holdover, within holdover specification per G.8275.1/2
            new_clock_class = CLOCK_CLASS_135
            new_time_traceable = '1'
        else:
            state = CLOCK_STATE_HOLDOVER_EXPIRED
            # T-BC in holdover, out of holdover specification per G.8275.1/2
            new_clock_class = CLOCK_CLASS_165
            new_time_traceable = '0'

    ctrl.ptp4l_ptp_source_state = state
    if new_clock_class is not None:
        new_data['clockClass'] = new_clock_class
    if new_time_traceable is not None:
        new_data['timeTraceable'] = new_time_traceable
    if new_freq_traceable is not None:
        new_data['frequencyTraceable'] = new_freq_traceable

    # use pmc to write ptp fields into this instance
    fields = ['clockClass',
              'clockAccuracy',
              'offsetScaledLogVariance',
              'currentUtcOffset',
              'currentUtcOffsetValid',
              'ptpTimescale',
              'timeTraceable',
              'frequencyTraceable',
              'timeSource']

    if any(new_data[field] != current_data[field]
           for field in fields):
        write_ptp4l_gm_fields(instance, new_data)


def check_gnss_signal(instance):
    """check GNSS signal and manage alarms"""
    collectd.debug(f"{PLUGIN} check_gnss_signal: {instance}")

    ctrl = ptpinstances[instance]
    base_port = get_base_port(ctrl.interface)
    collectd.info("%s check_gnss_signal %s ctrl.interface=%s base_port=%s"
                  % (PLUGIN, instance, ctrl.interface, base_port))
    # Use combined EEC+PPS state (worst-of) to stay consistent with
    # check_clock_class() which also uses get_dpll_state(). Previously
    # only PPS was queried here, causing holdover_timestamp to be
    # incorrectly cleared when PPS=LOCKED_HO_ACQ but EEC=HOLDOVER.
    state, pin = get_dpll_state(base_port)
    collectd.info(f"{PLUGIN} gnss-monitor instance: {instance} "
                  f"device {ctrl.interface} status {state.value} pin %s"
                  % (pin.pin_board_label if pin else "unknown"))
    # Per-source gate: judge GNSS by the GNSS pin's own presence (connected
    # or selectable on both EEC and PPS), not by which pin the DPLL selected.
    # GNSS gone (e.g. after dpll-mgr failover to the SDP0 backhaul) means the
    # alarm must stay/raise. No-op on non-dpll-mgr configs (see
    # get_gnss_source_state).
    gnss_state = get_gnss_source_state(base_port, state)
    if gnss_state is not state:
        collectd.info("%s %s GNSS signal not present on DPLL, treating GNSS "
                      "as %s for alarm"
                      % (PLUGIN, instance, gnss_state.value))
    check_gnss_alarm(instance, ctrl.gnss_signal_loss_alarm_object,
                     ctrl.interface, gnss_state)
    if state not in [CLOCK_STATE_LOCKED, CLOCK_STATE_LOCKED_HO_ACQ]:
        if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
            collectd.info("%s %s not locked to remote GNSS" %
                          (PLUGIN, obj.hostname))
        ctrl.log_throttle_count += 1


# Maps symbolic tspll_cfg config name -> (tspll_freq, clk_src) matching ptpinstance.pp
_TSPLL_CFG_MAP = {
    'default': (4, 0),
    'osc_25': (0, 0),
    'osc_122.88': (1, 0),
    'osc_125': (2, 0),
    'osc_153.6': (3, 0),
    'osc_156.25': (4, 0),
    'osc_245.76': (5, 0),
    'timeref_25': (0, 1),
    'timeref_122.88': (1, 1),
    'timeref_125': (2, 1),
    'timeref_153.6': (3, 1),
    'timeref_156.25': (4, 1),
    'timeref_245.76': (5, 1),
}

# Maps tspll_freq index -> frequency string as reported in sysfs
_TSPLL_FREQ_STR = {
    0: '25',
    1: '122.88',
    2: '125',
    3: '153.6',
    4: '156.25',
    5: '245.76',
}


def _parse_tspll_cfg_sysfs(content):
    """Parse tspll_cfg sysfs content into (freq_str, clk_src) from the TSPLL line.

    Sysfs format (two lines, we use the TSPLL line as the authoritative active state):
      SW conf: 156.25 MHz TIME_REF
      TSPLL: 156.25 MHz TIME_REF

    Returns (freq_str, clk_src) e.g. ('156.25', 1) or ('156.25', 0), or None on parse error.
    clk_src: 1 = TIME_REF, 0 = TCXO
    """
    for line in content.splitlines():
        if not line.startswith('TSPLL:'):
            continue
        # e.g. "TSPLL: 156.25 MHz TIME_REF"
        parts = line.split()
        # parts: ['TSPLL:', '156.25', 'MHz', 'TIME_REF' or 'TCXO']
        if len(parts) < 4:
            return None
        freq_str = parts[1]
        clk_src = 1 if parts[3] == 'TIME_REF' else 0
        return (freq_str, clk_src)
    return None


def check_tspll_cfg(instance):
    """Check tspll_cfg sysfs matches the configured value; raise alarm on mismatch.

    Compares both frequency and clock source (TIME_REF vs TCXO) against the
    symbolic value stored in clock-conf.conf (e.g. timeref_156.25, osc_125).
    Secondary E825 NICs without tspll_cfg sysfs raise an alarm when a tspll_cfg
    value is configured, as the configuration could not be applied.
    Raises/clears a separate alarm per interface.
    """
    ctrl = ptpinstances[instance]

    for interface, params in ctrl.clock_ports.items():
        alarm_obj = get_alarm_object(ALARM_CAUSE__TSPLL_CFG_MISMATCH, interface)
        if alarm_obj is None:
            continue

        configured = params.get('tspll_cfg')
        if not configured:
            if alarm_obj.raised:
                if clear_alarm(alarm_obj.eid) is True:
                    alarm_obj.raised = False
            continue

        expected = _TSPLL_CFG_MAP.get(configured)
        if expected is None:
            collectd.warning(f"{PLUGIN} {interface} unknown tspll_cfg value '{configured}'")
            continue
        expected_freq, expected_clk_src = expected
        expected_freq_str = _TSPLL_FREQ_STR.get(expected_freq)

        tspll_path = f'/sys/class/net/{interface}/device/tspll_cfg'
        if not os.path.exists(tspll_path):
            mismatch_detail = (
                f"{interface}: configured={configured}"
                f" but tspll_cfg sysfs not available (secondary NIC)"
            )
            collectd.warning(f"{PLUGIN} tspll_cfg mismatch: {mismatch_detail}")
            if not alarm_obj.raised:
                alarm_obj.reason += f' [{mismatch_detail}]'
                if raise_alarm(ALARM_CAUSE__TSPLL_CFG_MISMATCH, interface,
                               alarm_object=alarm_obj) is True:
                    alarm_obj.raised = True
            continue

        try:
            with open(tspll_path, 'r') as f:
                content = f.read()
        except OSError as e:
            collectd.warning(f"{PLUGIN} {interface} tspll_cfg read failed: {e}")
            continue

        actual = _parse_tspll_cfg_sysfs(content)
        if actual is None:
            collectd.warning(
                f"{PLUGIN} {interface} tspll_cfg sysfs unparseable: {content!r}")
            continue
        actual_freq_str, actual_clk_src = actual

        if (round(float(actual_freq_str), 2) != round(float(expected_freq_str), 2)
                or actual_clk_src != expected_clk_src):
            expected_src = 'TIME_REF' if expected_clk_src == 1 else 'TCXO'
            actual_src = 'TIME_REF' if actual_clk_src == 1 else 'TCXO'
            mismatch_detail = (
                f"{interface}: configured={configured}"
                f" (freq={expected_freq_str} MHz {expected_src})"
                f" actual=(freq={actual_freq_str} MHz {actual_src})"
            )
            collectd.warning(f"{PLUGIN} tspll_cfg mismatch: {mismatch_detail}")
            if not alarm_obj.raised:
                alarm_obj.reason += f' [{mismatch_detail}]'
                if raise_alarm(ALARM_CAUSE__TSPLL_CFG_MISMATCH, interface,
                               alarm_object=alarm_obj) is True:
                    alarm_obj.raised = True
        else:
            if alarm_obj.raised:
                if clear_alarm(alarm_obj.eid) is True:
                    alarm_obj.raised = False


def check_1pps_signal(instance):
    """check 1PPS signal and manage alarms"""
    collectd.debug(f"{PLUGIN} check_1pps_signal: {instance}")
    # Check GNSS signal status on primary NIC
    # Check SMA/1PPS signal status on secondary NIC

    pin_lookup = {
        'sma1': CGU_PIN_SMA1,
        'sma2': CGU_PIN_SMA2,
        # 'syncE': CGU_PIN_RCLKA
    }

    ctrl = ptpinstances[instance]
    for interface, pin_function in ctrl.clock_ports.items():
        alarm_obj = get_alarm_object(
            ALARM_CAUSE__1PPS_SIGNAL_LOSS, interface)
        if len(pin_function) == 0:
            # No pins are configured for the secondary NIC
            # It checks for alarm with the state of SMA1, SMA2 or GNSS-1PPS pins.
            # Use combined EEC+PPS state (worst-of) to stay consistent
            # with check_clock_class().
            state, pin = get_dpll_state(interface)
            collectd.info(f"{PLUGIN} Monitoring instance {instance} "
                          f"device {ctrl.interface} status {state.value} pin %s"
                          % (pin.pin_board_label if pin else "unknown"))
            # Per-source gate: a GNSS-fed clock port (e.g. GNR-D clock0) must
            # follow its own GNSS pin presence, not clear on a non-GNSS lock
            # after failover. No-op on non-dpll-mgr configs (see
            # get_gnss_source_state).
            check_gnss_alarm(instance, alarm_obj, ctrl.interface,
                             get_gnss_source_state(interface, state))
        else:
            # Pins are configured, check GNSS then SMA
            # First, check combined EEC+PPS DPLL state of GNSS
            state, pin = get_dpll_state(interface)
            if state not in [CLOCK_STATE_INVALID, CLOCK_STATE_UNLOCKED]:
                # NIC has a GNSS connection and it takes priority over SMA1/SMA2
                collectd.info(f"{PLUGIN} Monitoring instance {instance} "
                              f"device {interface} status {state.value} pin %s"
                              % (pin.pin_board_label if pin else "unknown"))
                # Per-source gate (same as above). A healthy SMA lock is a
                # valid non-GNSS source; the guard no-ops without dpll-mgr so
                # an SMA-locked clock is never treated as GNSS loss.
                check_gnss_alarm(instance, alarm_obj, interface,
                                 get_gnss_source_state(interface, state))
            else:
                # Check the SMA pins if they are configured
                for key, function in pin_function.items():
                    # Do not care about pins configured for 'output' functionality
                    if key in pin_lookup.keys() and function.lower() != CGU_PIN_SMA_OUTPUT:
                        pin_name = pin_lookup[key]
                    else:
                        # Do not care about the other pins
                        continue
                    pin = get_netlink_pin_status(interface, pin_name)
                    if pin:
                        collectd.info(f"{PLUGIN} Monitoring instance {instance} "
                                      f"device {interface} pin {pin.pin_board_label} "
                                      f"status {pin.pin_state.value}")
                        check_pin_alarm(instance, alarm_obj, interface, pin.pin_state)


#####################################################################
#
# Name       : read_func
#
# Description: The collectd audit entrypoint for PTP Monitoring
#
# Assumptions: collectd calls init_func one time.
#
#              retry init if needed
#              retry fm connect if needed
#              check service enabled state
#              check service running state
#                 error -> alarm host=<hostname>.ptp
#              check
#
#####################################################################


def _check_dpll_mgr_state():
    """Check dpll-mgr status.json and raise/clear holdover alarms.

    Called once per audit cycle from read_func(). Reads the status file
    written by dpll-mgr and raises appropriate alarms based on lock status.
    Holdover alarms escalate in severity as holdover progresses through tiers.
    Only acts if dpll-mgr managed instances exist on this host.
    """
    global _dpll_mgr_holdover_level

    # Use the dpll-mgr instance registered in ptpinstances
    if _dpll_mgr_instance_name is None:
        return  # No dpll-mgr on this host

    dpll_mgr_instance = _dpll_mgr_instance_name
    ctrl = ptpinstances.get(dpll_mgr_instance)
    if ctrl is None:
        return

    # Skip status check if process alarm is raised (file is stale)
    if ctrl.process_alarm_object.raised is True:
        return

    status = _dpll_mgr_status.read()
    if status is None:
        return  # No status file — dpll-mgr may not have started yet

    lock = status.get('dpll_lock_status')
    ever_locked = status.get('ever_locked', False)
    holdover_level = status.get('holdover_level', -1)
    holdover_duration_s = status.get('holdover_duration_s', 0)

    # Log dpll-mgr service and state (same pattern as other PTP instances)
    dpll_mgr_service = "dpll-mgr@" + dpll_mgr_instance + ".service"
    is_running = is_service_running(dpll_mgr_service)
    collectd.info("%s PTP service %s admin state:enabled running:%s"
                  % (PLUGIN, dpll_mgr_service, is_running))
    collectd.info("%s dpll-mgr %s status: %s"
                  % (PLUGIN, dpll_mgr_instance, status))

    if lock == 'holdover':
        ho_obj = ctrl.holdover_alarm_object
        severity = DPLL_MGR_HOLDOVER_SEVERITY.get(
            holdover_level, fm_constants.FM_ALARM_SEVERITY_WARNING)
        duration_min = int(holdover_duration_s) // 60

        if (ho_obj.raised is False
                or holdover_level != _dpll_mgr_holdover_level):
            # First raise or tier transition — re-raise with current
            # severity. Must reset raised flag to bypass raise_alarm()
            # early-return for already-raised alarms.
            ho_obj.raised = False
            ho_obj.severity = severity
            ho_obj.reason = (
                "%s DPLL holdover tier %d "
                "— timing reference lost for %d min"
                % (obj.hostname, holdover_level,
                   duration_min))
            collectd.info(
                "%s dpll-mgr holdover alarm: level=%d severity=%s "
                "duration=%d min for %s"
                % (PLUGIN, holdover_level, severity,
                   duration_min, dpll_mgr_instance))
            if not ever_locked:
                # Boot grace: don't raise alarm before first lock
                return
            if raise_alarm(ALARM_CAUSE__DPLL_MGR_HOLDOVER,
                           dpll_mgr_instance) is True:
                ho_obj.raised = True
                _dpll_mgr_holdover_level = holdover_level

        # Clear no-lock if it was raised before holdover
        if ctrl.nolock_alarm_object.raised is True:
            if clear_alarm(ctrl.nolock_alarm_object.eid) is True:
                ctrl.nolock_alarm_object.raised = False

    elif lock == 'unlocked' and ever_locked:
        # Only alarm after first lock achieved (boot grace)
        if ctrl.nolock_alarm_object.raised is False:
            collectd.info("%s dpll-mgr unlocked (loss of lock) for %s"
                          % (PLUGIN, dpll_mgr_instance))
            if raise_alarm(ALARM_CAUSE__NO_LOCK,
                           dpll_mgr_instance) is True:
                ctrl.nolock_alarm_object.raised = True

    elif lock in ('locked', 'locked_ho_acq'):
        # Clear both holdover and no-lock alarms on recovery
        ho_obj = ctrl.holdover_alarm_object
        if ho_obj.raised is True:
            if clear_alarm(ho_obj.eid) is True:
                ho_obj.raised = False
                _dpll_mgr_holdover_level = -1
                collectd.info("%s dpll-mgr holdover cleared for %s"
                              % (PLUGIN, dpll_mgr_instance))
        if ctrl.nolock_alarm_object.raised is True:
            if clear_alarm(ctrl.nolock_alarm_object.eid) is True:
                ctrl.nolock_alarm_object.raised = False
                collectd.info("%s dpll-mgr lock recovered for %s"
                              % (PLUGIN, dpll_mgr_instance))


def read_func():
    if obj.virtual is True:
        return 0

    if obj.init_complete is False:
        init_func()
        return 0

    if obj._node_ready is False:
        if obj.node_ready() is False:
            return 0

        try:
            # query FM for existing alarms.
            alarms = api.get_faults_by_id(PLUGIN_ALARMID)
        except Exception as ex:
            collectd.error("%s 'get_faults_by_id' exception ;"
                           " %s ; %s" %
                           (PLUGIN, PLUGIN_ALARMID, ex))
            return 0

        if alarms:
            for alarm in alarms:
                collectd.debug("%s found startup alarm '%s'" %
                               (PLUGIN, alarm.entity_instance_id))

                eid = alarm.entity_instance_id
                if eid is None:
                    collectd.error("%s startup alarm query error ; no eid" %
                                   PLUGIN)
                    continue

                # get the hostname host=<hostname>.stuff
                # split over base eid and then
                # compare that to this plugin's base eid
                # ignore alarms not for this host
                if eid.split('.')[0] != obj.base_eid:
                    continue
                else:
                    # load the state of the specific alarm
                    instance = eid.split('.')[1].split('=')
                    if instance[0] == 'ptp':
                        # clear all ptp alarms on process startup
                        # just in case interface names have changed
                        # since the alarm was raised.
                        if clear_alarm(eid) is False:
                            # if we can't clear the alarm now then error out.
                            collectd.error("%s failed to clear startup "
                                           "alarm %s:%s" %
                                           (PLUGIN, PLUGIN_ALARMID, eid))
                            # try again next time around
                            return 0
                        else:
                            collectd.info("%s cleared startup alarm '%s'" %
                                          (PLUGIN, alarm.entity_instance_id))
                    elif instance[0] == 'synce':
                        # synce alarms are managed by the synce plugin;
                        # do not clear them from the ptp plugin audit.
                        collectd.debug("%s skipping synce alarm '%s'" %
                                       (PLUGIN, alarm.entity_instance_id))
                    else:

                        if clear_alarm(eid) is False:
                            collectd.error("%s failed to clear invalid PTP "
                                           "alarm %s:%s" %
                                           (PLUGIN, PLUGIN_ALARMID,
                                            alarm.entity_instance_id))
                            return 0
                        else:
                            collectd.info("%s cleared found invalid startup"
                                          " alarm %s:%s" %
                                          (PLUGIN,
                                           PLUGIN_ALARMID,
                                           alarm.entity_instance_id))
        else:
            collectd.info("%s no startup alarms found" % PLUGIN)

    obj.audits += 1
    cgu_handler.read_cgu()
    cgu_dict = cgu_handler.cgu_output_to_dict()
    for clock_id, info in cgu_dict.items():
        collectd.info(f"{PLUGIN} DPLL clock_id: {clock_id} info: {info}")
    _resolve_reference_derived_roles()
    for instance_name, ctrl in ordered_instances.items():
        collectd.info("%s Instance: %s Instance type: %s"
                      % (PLUGIN, instance_name, ctrl.instance_type))
        instance = instance_name
        if ctrl.instance_type == PTP_INSTANCE_TYPE_GNSS_MONITOR:
            ptp_service = "gpsd.service"
            conf_file = PTPINSTANCE_PATH + instance_name + ".conf"
        else:
            ptp_service = ctrl.instance_type + "@" + instance_name + ".service"
            conf_file = (
                PTPINSTANCE_PATH + ctrl.instance_type + "-" + instance_name + ".conf"
            )

        # Clock instance does not have a service, thus check non-clock instance type
        if ctrl.instance_type != PTP_INSTANCE_TYPE_CLOCK:
            # This plugin supports PTP in-service state change by checking
            # service state on every audit ; every 5 minutes.
            data = subprocess.check_output([SYSTEMCTL,
                                            SYSTEMCTL_IS_ENABLED_OPTION,
                                            ptp_service]).decode()
            is_running = is_service_running(ptp_service)
            collectd.info("%s PTP service %s admin state:%s running:%s" %
                          (PLUGIN, ptp_service, data.rstrip(), is_running))

            if data.rstrip() == SYSTEMCTL_IS_DISABLED_RESPONSE:

                # Manage execution phase
                if ctrl.phase != RUN_PHASE__DISABLED:
                    ctrl.phase = RUN_PHASE__DISABLED
                    ctrl.log_throttle_count = 0

                if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
                    collectd.info("%s PTP Service %s Disabled" %
                                  (PLUGIN, ptp_service))
                ctrl.log_throttle_count += 1

                for o in [ctrl.nolock_alarm_object, ctrl.process_alarm_object,
                          ctrl.oot_alarm_object]:
                    if o.raised is True:
                        if clear_alarm(o.eid) is True:
                            o.raised = False
                        else:
                            collectd.error("%s %s:%s clear alarm failed "
                                           "; will retry" %
                                           (PLUGIN, PLUGIN_ALARMID, o.eid))
                continue

            if not is_running:
                # Manage execution phase
                if ctrl.phase != RUN_PHASE__NOT_RUNNING:
                    ctrl.phase = RUN_PHASE__NOT_RUNNING
                    ctrl.log_throttle_count = 0

                if ctrl.process_alarm_object.alarm == ALARM_CAUSE__PROCESS and ctrl.instance_type \
                        in [PTP_INSTANCE_TYPE_PTP4L,
                            PTP_INSTANCE_TYPE_PHC2SYS,
                            PTP_INSTANCE_TYPE_TS2PHC,
                            PTP_INSTANCE_TYPE_GNSS_MONITOR,
                            PTP_INSTANCE_TYPE_DPLL_MGR]:
                    # If the process is not running, raise the process alarm
                    if ctrl.process_alarm_object.raised is False:
                        collectd.error("%s PTP service %s enabled but not running" %
                                       (PLUGIN, ptp_service))
                        if raise_alarm(ALARM_CAUSE__PROCESS,
                                       instance_name, data=ptp_service) is True:
                            ctrl.process_alarm_object.raised = True

                # clear all other alarms if the 'process' alarm is raised
                elif ctrl.process_alarm_object.raised is True:
                    if clear_alarm(ctrl.process_alarm_object.eid) is True:
                        msg = 'cleared'
                        ctrl.process_alarm_object.raised = False
                    else:
                        msg = 'failed to clear'
                    collectd.info("%s %s %s:%s" %
                                  (PLUGIN, msg, PLUGIN_ALARMID,
                                   ctrl.process_alarm_object.eid))
                continue

            # Handle clearing the 'process' alarm if it is asserted and
            # the process is now running
            if ctrl.process_alarm_object.raised is True:
                if clear_alarm(ctrl.process_alarm_object.eid) is True:
                    ctrl.process_alarm_object.raised = False
                    collectd.info("%s PTP service %s enabled and running" %
                                  (PLUGIN, ptp_service))

            # Auto refresh the timestamping mode in case collectd runs
            # before the ptp manifest or the mode changes on the fly by
            # an in-service manifest.
            # Every 4 audits.
            if (not obj.audits % 4 and
                    ctrl.instance_type == PTP_INSTANCE_TYPE_PTP4L):
                read_timestamp_mode(conf_file)

        # Manage execution phase
        if ctrl.phase != RUN_PHASE__SAMPLING:
            ctrl.phase = RUN_PHASE__SAMPLING
            ctrl.log_throttle_count = 0

        # Handle other instance types
        if ctrl.instance_type == PTP_INSTANCE_TYPE_PTP4L:
            # Non-synce PTP
            check_ptp_regular(instance, ctrl, conf_file)

        # Check GNSS and 1PPS alarms if nmea source is configured
        if get_ts2phc_source(get_base_port(ctrl.interface)) == 'nmea':
            if (
                ctrl.instance_type == PTP_INSTANCE_TYPE_TS2PHC
                and ctrl.interface != DUMMY_INTERFACE
            ):
                check_gnss_signal(instance)
            if ctrl.instance_type == PTP_INSTANCE_TYPE_CLOCK:
                check_1pps_signal(instance)

        if ctrl.instance_type == PTP_INSTANCE_TYPE_CLOCK:
            check_tspll_cfg(instance)

        # Check time drift and manage PTP clock class if any ts2phc
        # source is configured, and instance type is PTP4l.
        base_port = get_base_port(ctrl.interface)
        if get_ts2phc_source(base_port) and \
           ctrl.instance_type == PTP_INSTANCE_TYPE_PTP4L:
            # Reset the per-poll relayed-triple record before routing so a
            # leader that does NOT go through check_clock_class this poll (e.g.
            # a T-BC relay via process_ptp_bc) cannot have handle_ptp4l_g8275_
            # fields() read a stale relayed triple from a previous poll.
            ctrl.ptp4l_relayed_triple = None
            ctrl.ptp4l_reselect_hold = False
            # Removed redundant call to check_time_drift()
            # Handled in check_ptp_regular() above
            # Manage PTP clock class only for configured follower PHC clocks
            if ctrl.disciplined_by_ts2phc and not ctrl.is_derived_instance \
               and not ctrl.is_managed_by_dpll_mgr:
                # Route by leader ROLE, not ts2phc source type: a PRTC-traceable
                # leader (NMEA, or a generic ts2phc that is a dpll-mgr gearshift
                # channel) is a T-GM and must use the local clockClass arbiter;
                # anything else is a T-BC relay following an upstream GM.
                if is_prtc_traceable_leader(base_port):
                    check_clock_class(instance)
                else:
                    process_ptp_bc(instance)

        if ctrl.instance_type == PTP_INSTANCE_TYPE_PTP4L:
            # Derived ptp4l instance: forward clock quality from reference
            if ctrl.is_derived_instance and not ctrl.is_managed_by_dpll_mgr:
                process_ptp4l_derived(instance)

            # PTP instance PHC, if not disciplined_by_ts2phc, i.e. disciplined
            # by PTP source, we further overwrites clockclass here. e.g.
            # upstream ptp-instance (when ts2phc_source = generic),
            # individual ptp-instance (when ts2phc_source = None or nmea)
            if not ctrl.is_derived_instance \
               and not ctrl.is_managed_by_dpll_mgr:
                handle_ptp4l_g8275_fields(instance)

        if ctrl.instance_type == PTP_INSTANCE_TYPE_PHC2SYS and ctrl.phc2sys_ha_enabled is True:
            process_phc2sys_ha(ctrl)

        if ctrl.instance_type == PTP_INSTANCE_TYPE_PHC2SYS:
            check_phc2sys_time_drift(instance, ctrl, conf_file)
            check_phc2sys_utc_ahead_of_phc(instance, ctrl)

        if ctrl.instance_type == PTP_INSTANCE_TYPE_GNSS_MONITOR:
            process_gnss_monitor(ctrl)

    # dpll-mgr state monitoring: read status.json and raise/clear alarms
    # for managed instances. Done once per audit cycle (not per-instance).
    _check_dpll_mgr_state()

    return 0


def process_gnss_monitor_alarm(ctrl, alarm_obj, device_path, raise_condition, state):
    if raise_condition:
        rc = raise_alarm(alarm_obj.alarm, device_path, state, alarm_obj)
        if rc is True:
            alarm_obj.raised = True

        if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
            collectd.info(
                "%s %s instance %s device_path %s alarm raised: %s"
                % (
                    PLUGIN,
                    ctrl.instance_type,
                    ctrl.timing_instance.instance_name,
                    device_path,
                    state,
                )
            )
        ctrl.log_throttle_count += 1
    else:
        if alarm_obj.raised is True:
            if clear_alarm(alarm_obj.eid) is True:
                alarm_obj.raised = False
                collectd.info(
                    "%s %s instance %s device path %s alarm cleared: %s"
                    % (
                        PLUGIN,
                        ctrl.instance_type,
                        ctrl.timing_instance.instance_name,
                        device_path,
                        state,
                    )
                )


def process_gnss_monitor(ctrl):
    collectd.debug(f"{PLUGIN} {ctrl.timing_instance.instance_name} process_gnss_monitor")
    # per device signal lock expected
    expected_signal_lock = True

    # per device expected satellite count, read from config file.
    expected_satellite_count = None
    try:
        expected_satellite_count = int(
            ctrl.timing_instance.config["global"]["satellite_count"]
        )
    except Exception as exc:
        collectd.error(
            "%s Reading satellite_count from gnss-monitor config file %s failed. error: %s"
            % (PLUGIN, ctrl.timing_instance.config_file_path, exc)
        )

    # per device expected signal quality db, read from config file.
    expected_signal_quality_db = None
    try:
        expected_signal_quality_db = float(
            ctrl.timing_instance.config['global']['signal_quality_db']
        )
    except Exception as exc:
        collectd.error(
            "%s Reading signal_quality_db from gnss-monitor config file %s failed. error: %s"
            % (PLUGIN, ctrl.timing_instance.config_file_path, exc)
        )

    ctrl.timing_instance.set_instance_state_data()
    for device_path in ctrl.timing_instance.device_paths:
        # alarm ALARM_CAUSE__GNSS_MONITOR_GNSS_SIGNAL_LOSS
        signal_lock = ctrl.timing_instance.state[device_path].lock_state
        raise_condition = signal_lock != expected_signal_lock

        alarm_obj = get_alarm_object(
            ALARM_CAUSE__GNSS_MONITOR_GNSS_SIGNAL_LOSS, device_path
        )
        state = f"signal lock {bool(signal_lock)} (expected: {expected_signal_lock})"

        process_gnss_monitor_alarm(ctrl, alarm_obj, device_path, raise_condition, state)

        # alarm ALARM_CAUSE__GNSS_MONITOR_SATELLITE_COUNT
        if expected_satellite_count is not None:
            satellite_count = ctrl.timing_instance.state[device_path].satellite_count
            raise_condition = satellite_count < expected_satellite_count

            alarm_obj = get_alarm_object(
                ALARM_CAUSE__GNSS_MONITOR_SATELLITE_COUNT, device_path
            )
            state = f"satellite count {satellite_count} (expected: >= {expected_satellite_count})"

            process_gnss_monitor_alarm(ctrl, alarm_obj, device_path, raise_condition, state)

        # alarm ALARM_CAUSE__GNSS_MONITOR_SIGNAL_QUALITY_DB
        if expected_signal_quality_db is not None:
            # alarm is based upon avg snr
            signal_quality_db = ctrl.timing_instance.state[
                device_path
            ].signal_quality_db.avg
            raise_condition = signal_quality_db < expected_signal_quality_db

            alarm_obj = get_alarm_object(
                ALARM_CAUSE__GNSS_MONITOR_SIGNAL_QUALITY_DB, device_path
            )
            state = (
                f"signal_quality_db {signal_quality_db}"
                f" (expected: >= {expected_signal_quality_db})"
            )

            process_gnss_monitor_alarm(ctrl, alarm_obj, device_path, raise_condition, state)


def process_phc2sys_ha(ctrl):
    # Update state for phc2sys instances
    collectd.debug(f"{PLUGIN} {ctrl.timing_instance.instance_name} process_phc2sys_ha")
    previous_state = ctrl.timing_instance.state['phc2sys_source_interface']
    ctrl.timing_instance.set_instance_state_data()
    phc2sys_source_interface = ctrl.timing_instance.state['phc2sys_source_interface']
    phc2sys_lock_state_forced = ctrl.timing_instance.state['phc2sys_forced_lock']
    phc2sys_valid_sources = ctrl.timing_instance.state['phc2sys_valid_sources']

    if phc2sys_source_interface is not None:
        active_source_priority = ctrl.timing_instance.config[phc2sys_source_interface][
            'ha_priority']
        # Update ctrl.interface with active clock source interface, to compute time drift later
        ctrl.interface = phc2sys_source_interface

    collectd.info("%s phc2sys source clock is %s for instance %s" % (
        PLUGIN, phc2sys_source_interface, ctrl.timing_instance.instance_name))

    # phc2sys_clock_source_loss
    if phc2sys_valid_sources is None:
        # Raise source loss alarm, no sources meet selection threshold
        rc = raise_alarm(ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_LOSS,
                         ctrl.timing_instance.instance_name,
                         0)
        if rc is True:
            ctrl.phc2sys_clock_source_loss.raised = True
        if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
            collectd.info("%s No clock sources meet selection threshold for instance %s" % (
                PLUGIN, ctrl.timing_instance.instance_name))
        ctrl.log_throttle_count += 1
    else:
        # Handle clearing no source clock alarm
        if ctrl.phc2sys_clock_source_loss.raised is True:
            if clear_alarm(ctrl.phc2sys_clock_source_loss.eid) is True:
                ctrl.phc2sys_clock_source_loss.raised = False
                collectd.info("%s Phc2sys instance %s source clock detected: %s" % (
                    PLUGIN, ctrl.timing_instance.instance_name, phc2sys_source_interface))

        # phc2sys_clock_source_no_lock
        # Check the configured interfaces for their lock state
        for interface in ctrl.timing_instance.interfaces:
            phc2sys_ha_source_prc = False
            domain_number = None
            max_gm_clockClass = \
                ctrl.timing_instance.config['global'].get(
                    'ha_max_gm_clockClass', '6')
            interface_uds_addr = ctrl.timing_instance.config[interface].get(
                'ha_uds_address', None)

            # Get the domain number for the interface ptp instance, check global domain if not
            # configured
            # If both interface and global domain number are not present, default to 0
            if ctrl.timing_instance.config.has_section(interface):
                domain_number = \
                    ctrl.timing_instance.config[interface].get(
                        'ha_domainNumber', None)
            if domain_number is None:
                domain_number = ctrl.timing_instance.config['global'].get(
                    'domainNumber', '0')

            alarm_obj = get_alarm_object(
                ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_NO_LOCK, interface)
            if interface_uds_addr:
                data = subprocess.check_output(
                    [PLUGIN_STATUS_QUERY_EXEC, '-s', interface_uds_addr, '-d',
                     domain_number, '-u', '-b', '0',
                     'GET PARENT_DATA_SET']).decode()
                # Save all parameters in an ordered dict
                m = OrderedDict()
                response = data.split('\n')
                for line in response:
                    if not ('PARENT_DATA_SET' in line):
                        # match key value array pairs
                        match = re_keyval.search(line)
                        if match:
                            k = match.group(1)
                            v = match.group(2)
                            m[k] = v
                try:
                    current_clock_class = m['gm.ClockClass']
                    if int(current_clock_class) <= int(max_gm_clockClass):
                        phc2sys_ha_source_prc = True
                except KeyError:
                    collectd.info("%s Phc2sy instance %s source clock %s: unable to read clockClass"
                                  % (PLUGIN, ctrl.timing_instance.instance_name,
                                     phc2sys_source_interface))
                    current_clock_class = None
            else:
                collectd.info("%s No ha_uds_address configured for instance %s, interface %s"
                              % (PLUGIN, ctrl.timing_instance.instance_name, interface))

            if phc2sys_ha_source_prc is False:
                rc = raise_alarm(ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_NO_LOCK, interface,
                                 current_clock_class)
                if rc is True:
                    alarm_obj.raised = True
                if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
                    collectd.info("%s Phc2sys instance %s source clock %s is not locked to a PRC"
                                  % (PLUGIN, ctrl.timing_instance.instance_name,
                                     phc2sys_source_interface))
                ctrl.log_throttle_count += 1
            else:
                if alarm_obj.raised is True:
                    if clear_alarm(alarm_obj.eid) is True:
                        alarm_obj.raised = False
                        # Reset so a subsequent degrade cycle re-asserts the
                        # fault with the current clockClass.
                        alarm_obj.last_reported_value = None
                        collectd.info(
                            "%s Phc2sys instance %s source clock %s is now locked to a PRC" %
                            (PLUGIN, ctrl.timing_instance.instance_name,
                             phc2sys_source_interface))

    # phc2sys_clock_source_selection_change
    if phc2sys_source_interface != previous_state and previous_state is not None:
        # Log an fm msg event for source selection change
        # Use the 'msg' alarm state to generate an event log
        # It is not necessary to persist an alarm for this change
        alarm_obj = get_alarm_object(ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_SELECTION_CHANGE,
                                     phc2sys_source_interface)
        rc = raise_alarm(ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_SELECTION_CHANGE,
                         phc2sys_source_interface, ctrl.timing_instance.instance_name,
                         alarm_state=fm_constants.FM_ALARM_STATE_MSG)
        if rc is True:
            alarm_obj.raised = True
            collectd.info("%s phc2sys instance %s clock source changed from %s to %s" % (
                PLUGIN, ctrl.timing_instance.instance_name, previous_state,
                phc2sys_source_interface))
        # Clear low priority alarm in order to re-evaluate the new source
        if ctrl.phc2sys_clock_source_low_priority.raised is True:
            if clear_alarm(ctrl.phc2sys_clock_source_low_priority.eid) is True:
                ctrl.phc2sys_clock_source_low_priority.raised = False

    # Deferring to check the following alarms to the next cicle,
    # because there is no selected source.
    #
    # Alarms:
    #    * forced source selected
    #    * phc2sys instance operating with lower priority source
    if phc2sys_source_interface is None or active_source_priority is None:
        collectd.info(f"{PLUGIN} Deferring to check 'source forced selection' and "
                      f"'Phc2sys instance operating with lower priority source'"
                      f"alarms.")
        return

    # Check if phc2sys is force locked to a specific interface
    if active_source_priority == "254" or phc2sys_lock_state_forced == 'True':
        # raise clock source forced alarm
        rc = raise_alarm(ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_FORCED_SELECTION,
                         ctrl.timing_instance.instance_name, 0)
        if rc is True:
            ctrl.phc2sys_clock_source_forced_selection.raised = True
        if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
            collectd.info("%s Phc2sys instance %s clock source selection has been overridden. "
                          "Only interface %s will be used as source clock." %
                          (PLUGIN, ctrl.timing_instance.instance_name,
                           phc2sys_source_interface))
        ctrl.log_throttle_count += 1
    elif ctrl.phc2sys_clock_source_forced_selection.raised is True:
        if clear_alarm(ctrl.phc2sys_clock_source_forced_selection.eid) is True:
            ctrl.phc2sys_clock_source_forced_selection.raised = False
            collectd.info("%s Phc2sys instance %s automatic clock source selection enabled." % (
                PLUGIN, ctrl.timing_instance.instance_name))

    # phc2sys_clock_source_low_priority
    if int(active_source_priority) < ctrl.timing_instance.state['highest_source_priority']:
        rc = raise_alarm(ALARM_CAUSE__PHC2SYS_CLOCK_SOURCE_LOW_PRIORITY,
                         ctrl.timing_instance.instance_name, phc2sys_source_interface)
        if rc is True:
            ctrl.phc2sys_clock_source_low_priority.raised = True
        if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
            collectd.info("%s Phc2sys instance %s operating with lower priority source: %s"
                          % (PLUGIN, ctrl.timing_instance.instance_name,
                             phc2sys_source_interface))
        ctrl.log_throttle_count += 1
    elif ctrl.phc2sys_clock_source_low_priority.raised is True:
        if clear_alarm(ctrl.phc2sys_clock_source_low_priority.eid) is True:
            ctrl.phc2sys_clock_source_low_priority.raised = False
            collectd.info("%s Phc2sys instance %s is using the highest priority clock source %s"
                          % (PLUGIN, ctrl.timing_instance.instance_name,
                             phc2sys_source_interface))


def read_time_status_np(conf_file, is_socket=False, domain_number="0"):
    # Let's read the clock info, Grand Master sig and skew
    #
    # sudo /usr/sbin/pmc -u -b 0 'GET TIME_STATUS_NP'
    #
    if is_socket:
        cmd = [PLUGIN_STATUS_QUERY_EXEC, '-s', conf_file, '-d', domain_number, '-u', '-b', '0',
               'GET TIME_STATUS_NP']
    else:
        cmd = [PLUGIN_STATUS_QUERY_EXEC, '-f', conf_file, '-u', '-b', '0',
               'GET TIME_STATUS_NP']

    data = subprocess.check_output(cmd).decode()

    got_master_offset = False
    master_offset = 0
    my_identity = ''
    gm_identity = ''
    gm_present = False
    obj.resp = data.split('\n')
    for line in obj.resp:
        if 'RESPONSE MANAGEMENT TIME_STATUS_NP' in line:
            collectd.debug("%s key       : %s" %
                           (PLUGIN, line.split()[0].split('-')[0]))
            my_identity = line.split()[0].split('-')[0]
        if 'master_offset' in line:
            collectd.debug("%s Offset    : %s" % (PLUGIN, line.split()[1]))
            master_offset = float(line.split()[1])
            got_master_offset = True
        if 'gmPresent' in line:
            collectd.debug("%s gmPresent : %s" % (PLUGIN, line.split()[1]))
            gm_present = line.split()[1]
        if 'gmIdentity' in line:
            collectd.debug("%s gmIdentity: %s" % (PLUGIN, line.split()[1]))
            gm_identity = line.split()[1]

    return my_identity, gm_present, gm_identity, got_master_offset, master_offset


def check_ptp_regular(instance, ctrl, conf_file):
    collectd.debug(f"{PLUGIN} check_ptp_regular {instance}")

    # Let's read the port status information
    #
    # sudo /usr/sbin/pmc -u -b 0 'GET PORT_DATA_SET'
    #
    data = subprocess.check_output(
        [PLUGIN_STATUS_QUERY_EXEC, '-f', conf_file, '-u', '-b', '0',
         'GET PORT_DATA_SET']).decode()

    port_locked = False
    port_states = []
    obj.resp = data.split('\n')
    for line in obj.resp:
        if 'portState' in line:
            collectd.debug("%s portState : %s" % (PLUGIN, line.split()[1]))
            port_state = line.split()[1]
            port_states.append(port_state)
            if port_state == 'SLAVE':
                port_locked = True

    my_identity, gm_present, gm_identity, got_master_offset, master_offset = (
        read_time_status_np(conf_file)
    )

    clock_locked = False
    ts2phc_source = get_ts2phc_source(get_base_port(ctrl.interface))
    base_port = get_base_port(ctrl.interface)
    # Route the lock determination by leader ROLE, not raw ts2phc source type —
    # consistent with the clockClass dispatch (is_prtc_traceable_leader). A
    # PRTC-traceable leader is a T-GM whose PHC is disciplined by its own
    # base_port DPLL: that is 'nmea', OR a '-s generic' ts2phc that is a
    # GNSS-disciplined dpll-mgr gearshift channel (the GNR-D E830 hybrid case).
    # For those, clock_locked must come from the base_port DPLL (PPS/EEC) — NOT
    # from a non-existent upstream T-BC relay. Only a generic leader that is NOT
    # PRTC-traceable (an actual relay following an upstream GM) uses the upstream
    # derivation below. Without this, a generic T-GM leader (E830) never sets
    # clock_locked and the GM no-lock guard raises a false 100.119.
    if ts2phc_source == 'nmea' or \
            (ts2phc_source == 'generic' and is_prtc_traceable_leader(base_port)):
        # Let's read the clock state from this leader's own base_port DPLL.
        collectd.info("%s check_ptp4l nmea path %s ctrl.interface=%s base_port=%s"
                      % (PLUGIN, instance, ctrl.interface, base_port))
        pps_status, _ = get_netlink_dpll_status(base_port, DeviceType.PPS)
        eec_status, _ = get_netlink_dpll_status(base_port, DeviceType.EEC)
        clock_locked = any(
            status in [CLOCK_STATE_LOCKED, CLOCK_STATE_LOCKED_HO_ACQ]
            for status in [pps_status, eec_status]
        )

        collectd.info(f"{PLUGIN} {obj.hostname} {instance} base port {base_port} "
                      f"eec {eec_status.value} pps {pps_status.value} clock_locked={clock_locked}")
    elif ts2phc_source == 'generic':
        # Non-traceable generic leader = T-BC relay following an upstream GM.
        # Let's read the upstream PTP clock state
        #
        # Determine upstream PTP instance, and query its Parent Data set.
        upstream_instance = None
        if phc2sys_source:
            upstream_instance = ptp4l_instance_map.get(phc2sys_source, None)
            if not upstream_instance:
                base_port = get_base_port(phc2sys_source)
                upstream_instance = ptp4l_instance_map.get(base_port, None)
        if upstream_instance:
            upstream_port_data_set = query_pmc_indexed(
                upstream_instance, 'PORT_DATA_SET'
            )
            upstream_port_locked = any(
                port['portState'] == 'SLAVE'
                for port in upstream_port_data_set.values()
            )

            upstream_time_status = query_pmc_indexed(
                upstream_instance, 'TIME_STATUS_NP'
            )
            # handles empty dictionaries gracefully without raising exceptions.
            upstream_identity = next(iter(upstream_time_status), None)
            upstream_gm_identity = None
            if upstream_identity:
                upstream_gm_identity = upstream_time_status[upstream_identity].get(
                    'gmIdentity', None
                )

            clock_locked = (upstream_identity and
                            upstream_identity != upstream_gm_identity and
                            upstream_port_locked)

    # Derived instance without ts2phc: check reference's slave port
    if not clock_locked and ctrl.is_derived_instance:
        reference_instance = ctrl.reference_ptp4l_instance
        if reference_instance:
            ref_port_data = query_pmc_indexed(
                reference_instance, 'PORT_DATA_SET', query_action='GET')
            clock_locked = any(
                pds.get('portState') == 'SLAVE'
                for pds in ref_port_data.values()
                if len(pds) >= 10
            )
            collectd.info(f"{PLUGIN} {instance} derived instance, "
                          f"reference {reference_instance} "
                          f"clock_locked={clock_locked}")

    # dpll-mgr-managed backhaul monitor (e.g. ptp01bh):
    # its base-port DPLL is disciplined by GNSS when GNSS is available (and
    # by SDP0 after failover), so the nmea clock_locked above can never
    # reveal a lost backhaul GM. Judge this instance by its OWN port/GM
    # instead: a healthy backhaul sits UNCALIBRATED or SLAVE with a GM
    # present (UNCALIBRATED when the instance is free-running and only
    # measures the GM, SLAVE when it servos to the GM); FAULTY (link down),
    # LISTENING (no GM), or gmPresent=false means the backhaul source is
    # gone. Override clock_locked so the existing NO_LOCK block below raises
    # the per-instance alarm. Gated strictly on is_managed_by_dpll_mgr, so
    # every other instance's path is unchanged. When the backhaul is HEALTHY
    # this leaves clock_locked True and check_time_drift()/OOT below still
    # runs (unlike routing to a separate checker, which would skip it
    # entirely); when the backhaul is LOST the NO_LOCK block returns early
    # (no GM -> no meaningful offset to sample), consistent with the existing
    # "not locked to GM" behavior for every instance.
    if ctrl.is_managed_by_dpll_mgr:
        port_healthy = any(
            ps in ('UNCALIBRATED', 'SLAVE') for ps in port_states)
        gm_ok = str(gm_present).lower() == 'true'
        clock_locked = port_healthy and gm_ok
        collectd.info("%s %s backhaul-monitor portStates=%s gmPresent=%s "
                      "clock_locked=%s"
                      % (PLUGIN, instance, port_states, gm_present,
                         clock_locked))

    # Handle case where this host is the Grand Master
    #   ... or assumes it is.
    if (my_identity == gm_identity or port_locked is False) and not clock_locked:
        if ctrl.nolock_alarm_object.raised is False:
            if raise_alarm(ALARM_CAUSE__NO_LOCK, instance, 0) is True:
                ctrl.nolock_alarm_object.raised = True

        # produce a throttled log while this host is not locked to the GM
        if not (ctrl.log_throttle_count % obj.INIT_LOG_THROTTLE):
            if instance:
                collectd.info("%s %s %s not locked to remote Grand Master "
                              "(%s)" % (PLUGIN, obj.hostname, instance, gm_identity))
            else:
                collectd.info("%s %s not locked to remote Grand Master "
                              "(%s)" % (PLUGIN, obj.hostname, gm_identity))
        ctrl.log_throttle_count += 1

        # No samples if we are not locked to a Grand Master
        return 0

    # Handle clearing nolock alarm
    elif ctrl.nolock_alarm_object.raised is True:
        collectd.info("%s %s %s locked to remote Grand Master "
                      "(%s)" % (PLUGIN, obj.hostname, instance, gm_identity))
        if clear_alarm(ctrl.nolock_alarm_object.eid) is True:
            ctrl.nolock_alarm_object.raised = False

    # When the local ptp4l instance is itself the grand master, the
    # master_offset reported in TIME_STATUS_NP can hold a stale value
    # populated while the instance was still a slave, before it became
    # master. That value is meaningless once the instance is the GM, so
    # ignore it and rely solely on the PHC-to-system offset for the
    # out-of-tolerance alarm logic. Comparing identities (rather than the
    # T-GM flag) also handles the case where a T-GM loses its GNSS signal
    # and locks to an external PTP GM: master_offset becomes meaningful
    # again once my_identity differs from gm_identity.
    if got_master_offset and my_identity != gm_identity:
        check_time_drift(instance, gm_identity, master_offset)
    else:
        check_time_drift(instance, gm_identity)

    # Keep this FIT test code but make it commented out for security
    # if os.path.exists('/var/run/fit/ptp_data'):
    #     master_offset = 0
    #     with open('/var/run/fit/ptp_data', 'r') as infile:
    #         for line in infile:
    #             master_offset = int(line)
    #             got_master_offset = True
    #             collectd.info("%s using ptp FIT data skew:%d" %
    #                           (PLUGIN, master_offset))
    #             break

    return 0


collectd.register_init(init_func)
collectd.register_read(read_func, interval=PLUGIN_AUDIT_INTERVAL)
