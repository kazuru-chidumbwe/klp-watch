#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Negative control: with no live patch activity, klp-watch reports nothing. If it reported events, alerts or
# sysfs changes here, every other test's events could be noise; an operator would be paged for nothing.
. "$(dirname "$0")/lib.sh"
test_init

watch_start
sleep 3
watch_stop
capture_kmsg
oracle quiet
pass
