.. role:: example-rule-emphasis

PTP Keywords
============

The Precision Time Protocol (PTP, IEEE 1588) synchronises the clocks of
a network to a grandmaster clock. In electrical substations, the power
profile of IEC/IEEE 61850-9-3 and IEEE C37.238 runs PTP directly on
Ethernet, Ethernet type ``0x88F7``, without IP. Merging units, relays
and phasor measurement units time stamp their measurements with it.

Suricata decodes PTP messages of version 2 (IEEE 1588-2008 and
IEEE 1588-2019) carried on Ethernet. PTP over UDP is not decoded.

The grandmaster sends Announce messages that describe its clock. Every
clock compares the Announce messages it receives with the best master
clock algorithm, which prefers the lowest ``priority1``, then the lowest
clock class, accuracy, variance and ``priority2``, then the lowest
clock identity. A device that announces a better clock than the
grandmaster, such as a lower ``priority1``, takes its place, and every
clock of the domain follows it.

The keywords on the fields of an Announce message
(``ptp.grandmaster_identity``, ``ptp.priority1``, ``ptp.clock_class``,
``ptp.time_source`` and ``ptp.steps_removed``) match only Announce
messages.

The PTP keywords match on Ethernet packets, so rules that use them are
``ether`` rules.

Sticky buffers are expected to be followed by one or more
:doc:`payload-keywords`.

ptp.message_type
----------------

Match on the type of the message: ``sync`` (0), ``delay_req`` (1),
``pdelay_req`` (2), ``pdelay_resp`` (3), ``follow_up`` (8),
``delay_resp`` (9), ``pdelay_resp_follow_up`` (10), ``announce`` (11),
``signaling`` (12) or ``management`` (13).

``ptp.message_type`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."ptp.message_type".enum_values'``

Example rule, a Management message, which can change the settings of a
clock:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP management message"; :example-rule-emphasis:`ptp.message_type:management;` sid:1; rev:1;)

ptp.domain
----------

Match on the domain number of the message. The power profile uses
domain 0 by default.

``ptp.domain`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP message outside domain 0"; :example-rule-emphasis:`ptp.domain:!0;` sid:2; rev:1;)

ptp.flags
---------

Match on the flag field of the message, as a 16-bit number whose first
octet is the high octet. The bits are:

============ ==============================
Value        Flag
============ ==============================
``0x0001``   leap61
``0x0002``   leap59
``0x0004``   currentUtcOffsetValid
``0x0008``   ptpTimescale
``0x0010``   timeTraceable
``0x0020``   frequencyTraceable
``0x0040``   synchronizationUncertain
``0x0100``   alternateMasterFlag
``0x0200``   twoStepFlag
``0x0400``   unicastFlag
``0x2000``   PTP profile specific 1
``0x4000``   PTP profile specific 2
============ ==============================

``ptp.flags`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

Example rule, an Announce message of a grandmaster whose time is not
traceable to a primary reference:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP grandmaster time not traceable"; ptp.message_type:announce; :example-rule-emphasis:`ptp.flags:&0x0010=0;` sid:3; rev:1;)

ptp.clock_identity
------------------

Sticky buffer to match on the clock identity of the port that sent the
message, the 8 octets of ``sourcePortIdentity.clockIdentity``.

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP message from a clock"; :example-rule-emphasis:`ptp.clock_identity; content:"|00 1b 19 ff fe 00 00 01|"; bsize:8;` sid:4; rev:1;)

``ptp.clock_identity`` is a 'sticky buffer'.

``ptp.clock_identity`` can be used as ``fast_pattern``.

ptp.grandmaster_identity
------------------------

Sticky buffer to match on the clock identity of the grandmaster that an
Announce message describes, its 8 octets.

Example rule, an Announce message of a grandmaster other than the one
expected:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP unexpected grandmaster"; :example-rule-emphasis:`ptp.grandmaster_identity; content:!"|00 1b 19 ff fe 00 00 01|";` sid:5; rev:1;)

``ptp.grandmaster_identity`` is a 'sticky buffer'.

``ptp.grandmaster_identity`` can be used as ``fast_pattern``.

The buffer can be used with :doc:`datasets` to check that the
grandmasters announced are the ones expected, listed in the file that
``load`` names, each encoded in base64::

    alert ether any any -> any any (msg:"PTP grandmaster not in the list"; ptp.grandmaster_identity; dataset:isnotset,ptp-gm,type string,load gm.lst; sid:6; rev:1;)

ptp.priority1
-------------

Match on ``priority1`` of the grandmaster, from an Announce message.
The best master clock algorithm prefers the lowest value; the default is
128.

``ptp.priority1`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

Example rule, a grandmaster that announces a ``priority1`` below the
default, so that it wins over the clocks that keep the default, as a
rogue grandmaster could:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP grandmaster priority1 below 128"; :example-rule-emphasis:`ptp.priority1:<128;` sid:7; rev:1;)

ptp.clock_class
---------------

Match on the clock class of the grandmaster, from an Announce message.
Class 6 is a clock synchronised to a primary reference time source,
such as a GNSS receiver; class 7 is a clock that was of class 6 and lost
its reference, in holdover; class 248 is the default class.

``ptp.clock_class`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

Example rule, a grandmaster that is not synchronised to a primary
reference:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP grandmaster lost its reference"; :example-rule-emphasis:`ptp.clock_class:>6;` sid:8; rev:1;)

ptp.time_source
---------------

Match on the time source of the grandmaster, from an Announce message:
``atomic_clock`` (0x10), ``gnss`` (0x20), ``terrestrial_radio`` (0x30),
``serial_time_code`` (0x39), ``ptp`` (0x40), ``ntp`` (0x50),
``hand_set`` (0x60), ``other`` (0x90) or ``internal_oscillator`` (0xA0).

``ptp.time_source`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."ptp.time_source".enum_values'``

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP grandmaster on its internal oscillator"; :example-rule-emphasis:`ptp.time_source:internal_oscillator;` sid:9; rev:1;)

ptp.steps_removed
-----------------

Match on the number of boundary clocks between the grandmaster and the
clock that sent an Announce message.

``ptp.steps_removed`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"PTP grandmaster far away"; :example-rule-emphasis:`ptp.steps_removed:>4;` sid:10; rev:1;)
