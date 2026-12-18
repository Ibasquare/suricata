IEC 60870-5-104 Keywords
========================

IEC 60870-5-104 (IEC 104) is the telecontrol protocol that links
control centres to substations and other remote stations over TCP,
by default on port 2404. Suricata parses each APDU as one transaction,
in the direction it was sent.

The parser is disabled by default. Enable it in ``suricata.yaml``::

  app-layer:
    protocols:
      iec104:
        enabled: yes
        detection-ports:
          dp: 2404

Every APDU starts with a control field (the APCI) of one of three
formats:

* ``i``: numbered information transfer, which carries an ASDU;
* ``s``: numbered supervisory function, which acknowledges I-format
  APDUs;
* ``u``: unnumbered control function: STARTDT, STOPDT and TESTFR.

An ASDU has a type identification, a cause of transmission, an
originator address, a common address and a list of information objects,
each with its own address.

The keywords below use :ref:`unsigned integers <rules-integer-keywords>`.
Those that name values can also be given the name.

Example rule that matches a single command, select or execute, sent to
the controlled station::

  alert iec104 any any -> any 2404 (msg:"IEC 104 single command"; \
      iec104.type_id:C_SC_NA_1; iec104.cot:activation; sid:1;)

iec104.apci_type
----------------

Match on the format of the APDU: ``i``, ``s`` or ``u``.

``iec104.apci_type`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`
(0 for ``i``, 1 for ``s`` and 3 for ``u``).

See ``suricata --list-keywords=json | jq '."iec104.apci_type".enum_values'``

Examples::

  iec104.apci_type:s;
  iec104.apci_type:!i;

iec104.u_function
-----------------

Match on the function of a U-format APDU, given as its first control
octet: ``startdt_act`` (7), ``startdt_con`` (11), ``stopdt_act`` (19),
``stopdt_con`` (35), ``testfr_act`` (67) or ``testfr_con`` (131).

``iec104.u_function`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."iec104.u_function".enum_values'``

Examples::

  iec104.u_function:stopdt_act;
  iec104.u_function:67;

iec104.type_id
--------------

Match on the type identification of the ASDU. The names are those of
IEC 60870-5-101 and -104, such as ``M_SP_NA_1`` (1), ``M_ME_NC_1`` (13),
``C_SC_NA_1`` (45), ``C_DC_NA_1`` (46), ``C_SE_NC_1`` (50),
``C_IC_NA_1`` (100) or ``C_CS_NA_1`` (103).

``iec104.type_id`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."iec104.type_id".enum_values'``

Examples::

  iec104.type_id:C_SC_NA_1;
  iec104.type_id:44-70;

The second example matches the process commands, type identifications
45 to 69: a range excludes its bounds.

iec104.cot
----------

Match on the cause of transmission: its low six bits, without the test
and negative confirmation bits. Named values include ``spontaneous`` (3),
``activation`` (6), ``activation_con`` (7), ``deactivation`` (8),
``activation_termination`` (10) and ``interrogated_by_station`` (20).

``iec104.cot`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."iec104.cot".enum_values'``

Examples::

  iec104.cot:activation;
  iec104.cot:unknown_ioa;

iec104.originator
-----------------

Match on the originator address of the ASDU.

``iec104.originator`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

Example::

  iec104.originator:!0;

iec104.common_address
---------------------

Match on the common address of the ASDU, which usually names the
station.

``iec104.common_address`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

Examples::

  iec104.common_address:1;
  iec104.common_address:65535;

The value 65535 is the global address.

iec104.ioa
----------

Match on the information object addresses of the ASDU. When the ASDU
holds a sequence (the SQ bit is set), each object gets the address of
the first one plus its position.

``iec104.ioa`` uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`
and is a :ref:`multi-integer <multi-integers>`.

Examples::

  iec104.ioa:5000;
  iec104.ioa:>=100,all;
  iec104.ioa:count >10;

Frames
------

The ``frame`` keyword can match the raw bytes of:

* ``iec104.apdu``: the whole APDU, from the start octet 0x68;
* ``iec104.asdu``: the ASDU of an I-format APDU.

Example that matches the activation of a float set-point command (type
50, one object, cause 6)::

  alert iec104 any any -> any 2404 (msg:"IEC 104 float set-point"; \
      frame:iec104.asdu; content:"|32 01 06|"; startswith; sid:2;)

Events
------

The parser sets these app-layer events, which
``rules/iec104-events.rules`` turns into alerts:

* ``iec104.invalid_apdu_start``: the data does not start with 0x68. The
  parser stops on that connection;
* ``iec104.invalid_apdu_length``: the length octet is below 4, which
  stops the parser, or above 253;
* ``iec104.invalid_control_field``: the control field is not a valid I,
  S or U format, or an S or U-format APDU carries data;
* ``iec104.malformed_asdu``: the ASDU is shorter than its header, or its
  information objects do not fill it exactly;
* ``iec104.unknown_type_id``: the type identification is not defined by
  IEC 60870-5-101 or -104;
* ``iec104.too_many_transactions``: more APDUs are waiting for
  inspection than ``app-layer.protocols.iec104.max-tx`` allows.
