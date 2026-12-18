/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

// Author: Sami Ben Mariem

//! Parser for MMS PDUs (ISO 9506-2). The PDU type, the service, the
//! names of the objects and the values are read for the services that
//! IEC 61850 and TASE.2 (IEC 60870-6) use; the other services are
//! recognised by their tag only.

use super::ber::{self, Tlv, CLASS_CONTEXT, CLASS_UNIVERSAL};
use crate::detect::EnumString;
use suricata_derive::EnumStringU8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum MmsPduType {
    ConfirmedRequest = 0,
    ConfirmedResponse = 1,
    ConfirmedError = 2,
    Unconfirmed = 3,
    Reject = 4,
    CancelRequest = 5,
    CancelResponse = 6,
    CancelError = 7,
    InitiateRequest = 8,
    InitiateResponse = 9,
    InitiateError = 10,
    ConcludeRequest = 11,
    ConcludeResponse = 12,
    ConcludeError = 13,
}

/// The confirmed services, by their tag in ConfirmedServiceRequest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum ConfirmedService {
    Status = 0,
    GetNameList = 1,
    Identify = 2,
    Rename = 3,
    Read = 4,
    Write = 5,
    GetVariableAccessAttributes = 6,
    DefineNamedVariable = 7,
    DefineScatteredAccess = 8,
    GetScatteredAccessAttributes = 9,
    DeleteVariableAccess = 10,
    DefineNamedVariableList = 11,
    GetNamedVariableListAttributes = 12,
    DeleteNamedVariableList = 13,
    DefineNamedType = 14,
    GetNamedTypeAttributes = 15,
    DeleteNamedType = 16,
    Input = 17,
    Output = 18,
    TakeControl = 19,
    RelinquishControl = 20,
    DefineSemaphore = 21,
    DeleteSemaphore = 22,
    ReportSemaphoreStatus = 23,
    ReportPoolSemaphoreStatus = 24,
    ReportSemaphoreEntryStatus = 25,
    InitiateDownloadSequence = 26,
    DownloadSegment = 27,
    TerminateDownloadSequence = 28,
    InitiateUploadSequence = 29,
    UploadSegment = 30,
    TerminateUploadSequence = 31,
    RequestDomainDownload = 32,
    RequestDomainUpload = 33,
    LoadDomainContent = 34,
    StoreDomainContent = 35,
    DeleteDomain = 36,
    GetDomainAttributes = 37,
    CreateProgramInvocation = 38,
    DeleteProgramInvocation = 39,
    Start = 40,
    Stop = 41,
    Resume = 42,
    Reset = 43,
    Kill = 44,
    GetProgramInvocationAttributes = 45,
    ObtainFile = 46,
    DefineEventCondition = 47,
    DeleteEventCondition = 48,
    GetEventConditionAttributes = 49,
    ReportEventConditionStatus = 50,
    AlterEventConditionMonitoring = 51,
    TriggerEvent = 52,
    DefineEventAction = 53,
    DeleteEventAction = 54,
    GetEventActionAttributes = 55,
    ReportEventActionStatus = 56,
    DefineEventEnrollment = 57,
    DeleteEventEnrollment = 58,
    AlterEventEnrollment = 59,
    ReportEventEnrollmentStatus = 60,
    GetEventEnrollmentAttributes = 61,
    AcknowledgeEventNotification = 62,
    GetAlarmSummary = 63,
    GetAlarmEnrollmentSummary = 64,
    ReadJournal = 65,
    WriteJournal = 66,
    InitializeJournal = 67,
    ReportJournalStatus = 68,
    CreateJournal = 69,
    DeleteJournal = 70,
    GetCapabilityList = 71,
    FileOpen = 72,
    FileRead = 73,
    FileClose = 74,
    FileRename = 75,
    FileDelete = 76,
    FileDirectory = 77,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum UnconfirmedService {
    InformationReport = 0,
    UnsolicitedStatus = 1,
    EventNotification = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum ErrorClass {
    VmdState = 0,
    ApplicationReference = 1,
    Definition = 2,
    Resource = 3,
    Service = 4,
    ServicePreempt = 5,
    TimeResolution = 6,
    Access = 7,
    Initiate = 8,
    Conclude = 9,
    Cancel = 10,
    File = 11,
    Others = 12,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum DataAccessError {
    ObjectInvalidated = 0,
    HardwareFault = 1,
    TemporarilyUnavailable = 2,
    ObjectAccessDenied = 3,
    ObjectUndefined = 4,
    InvalidAddress = 5,
    TypeUnsupported = 6,
    TypeInconsistent = 7,
    ObjectAttributeInconsistent = 8,
    ObjectAccessUnsupported = 9,
    ObjectNonExistent = 10,
    ObjectValueInvalid = 11,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum ObjectClass {
    NamedVariable = 0,
    ScatteredAccess = 1,
    NamedVariableList = 2,
    NamedType = 3,
    Semaphore = 4,
    EventCondition = 5,
    EventAction = 6,
    EventEnrollment = 7,
    Journal = 8,
    Domain = 9,
    ProgramInvocation = 10,
    OperatorStation = 11,
}

/// The application that an association serves, as the names of its
/// objects show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumStringU8)]
#[repr(u8)]
pub enum Application {
    Iec61850 = 1,
    Tase2 = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectName {
    Vmd(Vec<u8>),
    Domain { domain: Vec<u8>, item: Vec<u8> },
    Aa(Vec<u8>),
}

impl ObjectName {
    /// The identifier of the object within its scope.
    pub fn item(&self) -> &[u8] {
        match self {
            ObjectName::Vmd(n) | ObjectName::Aa(n) => n,
            ObjectName::Domain { item, .. } => item,
        }
    }

    pub fn domain(&self) -> Option<&[u8]> {
        match self {
            ObjectName::Domain { domain, .. } => Some(domain),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectScope {
    Vmd,
    Domain(Vec<u8>),
    Aa,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Initiate {
    pub local_detail: Option<i64>,
    pub max_serv_outstanding_calling: Option<i64>,
    pub max_serv_outstanding_called: Option<i64>,
    pub nesting_level: Option<i64>,
    pub version: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ServiceError {
    pub class: u32,
    pub code: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reject {
    pub invoke_id: Option<u32>,
    /// The kind of PDU rejected, as the tag of the reason.
    pub pdu: u32,
    pub code: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MmsPdu {
    pub pdu_type: MmsPduType,
    pub invoke_id: Option<u32>,
    pub confirmed_service: Option<ConfirmedService>,
    pub unconfirmed_service: Option<UnconfirmedService>,
    /// The variables that the PDU names.
    pub variables: Vec<ObjectName>,
    /// The named variable lists that the PDU names.
    pub variable_lists: Vec<ObjectName>,
    /// The encoded values of a write request, a list of Data.
    pub data: Option<Vec<u8>>,
    /// The encoded results of a read or an information report, a list
    /// of AccessResult.
    pub access_results: Option<Vec<u8>>,
    /// The results of a write: None for success, or the error.
    pub write_results: Vec<Option<i64>>,
    pub object_class: Option<u32>,
    pub object_scope: Option<ObjectScope>,
    pub continue_after: Option<Vec<u8>>,
    pub identifiers: Vec<Vec<u8>>,
    pub more_follows: Option<bool>,
    pub vendor: Option<Vec<u8>>,
    pub model: Option<Vec<u8>>,
    pub revision: Option<Vec<u8>>,
    pub file_names: Vec<Vec<u8>>,
    pub initiate: Option<Initiate>,
    pub error: Option<ServiceError>,
    pub reject: Option<Reject>,
    /// Set when a part of the PDU could not be read.
    pub malformed: bool,
    /// The positions, in the variables followed by the variable lists,
    /// of the names that have a domain: the domains can then be found
    /// by index in constant time.
    domain_refs: Vec<u32>,
}

impl MmsPdu {
    fn new(pdu_type: MmsPduType) -> Self {
        MmsPdu {
            pdu_type,
            invoke_id: None,
            confirmed_service: None,
            unconfirmed_service: None,
            variables: Vec::new(),
            variable_lists: Vec::new(),
            data: None,
            access_results: None,
            write_results: Vec::new(),
            object_class: None,
            object_scope: None,
            continue_after: None,
            identifiers: Vec::new(),
            more_follows: None,
            vendor: None,
            model: None,
            revision: None,
            file_names: Vec::new(),
            initiate: None,
            error: None,
            reject: None,
            malformed: false,
            domain_refs: Vec::new(),
        }
    }

    /// The name at an index of the variables followed by the variable
    /// lists.
    pub fn name_at(&self, i: usize) -> Option<&ObjectName> {
        match i.checked_sub(self.variables.len()) {
            None => self.variables.get(i),
            Some(j) => self.variable_lists.get(j),
        }
    }

    /// The domain at an index of the domains that the PDU names: those
    /// of its domain-specific variables and variable lists, then the
    /// domain of a name list request.
    pub fn domain_at(&self, i: usize) -> Option<&[u8]> {
        match self.domain_refs.get(i) {
            Some(&k) => self.name_at(k as usize).and_then(|n| n.domain()),
            None if i == self.domain_refs.len() => match &self.object_scope {
                Some(ObjectScope::Domain(d)) => Some(d),
                _ => None,
            },
            None => None,
        }
    }

    /// The application that the names of the PDU show, if any.
    pub fn application(&self) -> Option<Application> {
        self.variables
            .iter()
            .chain(self.variable_lists.iter())
            .map(|n| n.item())
            .chain(self.identifiers.iter().map(|i| i.as_slice()))
            .find_map(application_of)
    }
}

/// Object names that IEC 60870-6-503 (TASE.2) defines.
const TASE2_NAMES: &[&[u8]] = &[
    b"Bilateral_Table_ID",
    b"DSConditions_Detected",
    b"Event_Code_Detected",
    b"IM_Transfer_Set",
    b"Info_Mess_Header",
    b"Next_DSTransfer_Set",
    b"Supported_Features",
    b"TASE2_Version",
    b"Transfer_Report_ACK",
    b"Transfer_Report_NACK",
    b"Transfer_Set_Name",
    b"Transfer_Set_Time_Stamp",
];

/// Functional constraints of IEC 61850-7-2 and IEC 61850-8-1, the
/// second component of the name of an IEC 61850 object in MMS.
const IEC61850_FCS: &[&[u8]] = &[
    b"BL", b"BR", b"CF", b"CO", b"DC", b"EX", b"GO", b"GS", b"LG", b"MS", b"MX", b"OR", b"RP",
    b"SE", b"SG", b"SP", b"SR", b"ST", b"SV", b"US",
];

/// The application that the identifier of an object belongs to, if it
/// shows one.
pub fn application_of(item: &[u8]) -> Option<Application> {
    if TASE2_NAMES.contains(&item) {
        return Some(Application::Tase2);
    }
    // LNName$FC or LNName$FC$...
    let mut parts = item.split(|c| *c == b'$');
    let ln = parts.next()?;
    let fc = parts.next()?;
    if !ln.is_empty() && IEC61850_FCS.contains(&fc) {
        return Some(Application::Iec61850);
    }
    None
}

fn parse_object_name(t: &Tlv<'_>) -> Option<ObjectName> {
    if t.tag.class != CLASS_CONTEXT {
        return None;
    }
    match t.tag.number {
        0 => Some(ObjectName::Vmd(t.value.to_vec())),
        1 => {
            let e = ber::elements(t.value)?;
            if e.len() != 2 {
                return None;
            }
            Some(ObjectName::Domain {
                domain: e[0].value.to_vec(),
                item: e[1].value.to_vec(),
            })
        }
        2 => Some(ObjectName::Aa(t.value.to_vec())),
        _ => None,
    }
}

/// An ObjectName within an explicit tag.
fn parse_explicit_object_name(v: &[u8]) -> Option<ObjectName> {
    let (_, t) = ber::parse(v).ok()?;
    parse_object_name(&t)
}

/// A listOfVariable: the names of the variables given by name.
fn parse_list_of_variable(v: &[u8], pdu: &mut MmsPdu) -> Option<()> {
    for seq in ber::elements(v)? {
        let spec = ber::Elements::new(seq.value).next()?;
        // VariableSpecification: name [0], or an address or a
        // description, which have no name.
        if spec.tag.is(CLASS_CONTEXT, 0) {
            pdu.variables.push(parse_explicit_object_name(spec.value)?);
        }
    }
    Some(())
}

/// A VariableAccessSpecification, the CHOICE element itself.
fn parse_variable_access(t: &Tlv<'_>, pdu: &mut MmsPdu) -> Option<()> {
    match (t.tag.class, t.tag.number) {
        (CLASS_CONTEXT, 0) => parse_list_of_variable(t.value, pdu),
        (CLASS_CONTEXT, 1) => {
            pdu.variable_lists
                .push(parse_explicit_object_name(t.value)?);
            Some(())
        }
        _ => None,
    }
}

/// A FileName: the components joined with '/'.
fn parse_file_name(v: &[u8]) -> Option<Vec<u8>> {
    let parts = ber::elements(v)?;
    let mut name = Vec::new();
    for (n, p) in parts.iter().enumerate() {
        if n > 0 {
            name.push(b'/');
        }
        name.extend_from_slice(p.value);
    }
    Some(name)
}

fn parse_service_error(v: &[u8]) -> Option<ServiceError> {
    let class = ber::find(v, CLASS_CONTEXT, 0)?;
    let (_, c) = ber::parse(class.value).ok()?;
    if c.tag.class != CLASS_CONTEXT {
        return None;
    }
    Some(ServiceError {
        class: c.tag.number,
        code: ber::as_i64(c.value)?,
    })
}

fn parse_initiate(v: &[u8]) -> Option<Initiate> {
    let mut init = Initiate::default();
    for e in ber::elements(v)? {
        if e.tag.class != CLASS_CONTEXT {
            continue;
        }
        match e.tag.number {
            0 => init.local_detail = ber::as_i64(e.value),
            1 => init.max_serv_outstanding_calling = ber::as_i64(e.value),
            2 => init.max_serv_outstanding_called = ber::as_i64(e.value),
            3 => init.nesting_level = ber::as_i64(e.value),
            4 => {
                if let Some(version) = ber::find(e.value, CLASS_CONTEXT, 0) {
                    init.version = ber::as_i64(version.value);
                }
            }
            _ => {}
        }
    }
    Some(init)
}

fn parse_request(service: ConfirmedService, v: &[u8], pdu: &mut MmsPdu) -> Option<()> {
    match service {
        ConfirmedService::Read => {
            let spec = ber::find(v, CLASS_CONTEXT, 1)?;
            let (_, choice) = ber::parse(spec.value).ok()?;
            parse_variable_access(&choice, pdu)?;
        }
        ConfirmedService::Write => {
            let e = ber::elements(v)?;
            if e.len() != 2 || !e[1].tag.is(CLASS_CONTEXT, 0) {
                return None;
            }
            parse_variable_access(&e[0], pdu)?;
            pdu.data = Some(e[1].value.to_vec());
        }
        ConfirmedService::GetNameList => {
            for e in ber::elements(v)? {
                match (e.tag.class, e.tag.number) {
                    (CLASS_CONTEXT, 0) => {
                        let class = ber::find(e.value, CLASS_CONTEXT, 0)?;
                        pdu.object_class = ber::as_u32(class.value);
                    }
                    (CLASS_CONTEXT, 1) => {
                        let (_, scope) = ber::parse(e.value).ok()?;
                        pdu.object_scope = match scope.tag.number {
                            0 => Some(ObjectScope::Vmd),
                            1 => Some(ObjectScope::Domain(scope.value.to_vec())),
                            2 => Some(ObjectScope::Aa),
                            _ => None,
                        };
                    }
                    (CLASS_CONTEXT, 2) => pdu.continue_after = Some(e.value.to_vec()),
                    _ => {}
                }
            }
        }
        ConfirmedService::GetVariableAccessAttributes => {
            let (_, choice) = ber::parse(v).ok()?;
            if choice.tag.is(CLASS_CONTEXT, 0) {
                pdu.variables
                    .push(parse_explicit_object_name(choice.value)?);
            }
        }
        ConfirmedService::DefineNamedVariableList => {
            let e = ber::elements(v)?;
            if e.len() != 2 {
                return None;
            }
            pdu.variable_lists.push(parse_object_name(&e[0])?);
            parse_list_of_variable(e[1].value, pdu)?;
        }
        ConfirmedService::GetNamedVariableListAttributes => {
            pdu.variable_lists.push(parse_explicit_object_name(v)?);
        }
        ConfirmedService::DeleteNamedVariableList => {
            if let Some(list) = ber::find(v, CLASS_CONTEXT, 1) {
                for name in ber::elements(list.value)? {
                    pdu.variable_lists.push(parse_object_name(&name)?);
                }
            }
        }
        ConfirmedService::ObtainFile | ConfirmedService::FileRename => {
            // sourceFile [1] and destinationFile [2], or currentFileName
            // [0] and newFileName [1].
            for e in ber::elements(v)? {
                if e.tag.class == CLASS_CONTEXT && e.tag.number <= 2 && e.tag.constructed {
                    if service == ConfirmedService::ObtainFile && e.tag.number == 0 {
                        continue;
                    }
                    pdu.file_names.push(parse_file_name(e.value)?);
                }
            }
        }
        ConfirmedService::FileOpen | ConfirmedService::FileDirectory => {
            for e in ber::elements(v)? {
                if e.tag.class == CLASS_CONTEXT && e.tag.constructed && e.tag.number <= 1 {
                    pdu.file_names.push(parse_file_name(e.value)?);
                }
            }
        }
        ConfirmedService::FileDelete => {
            pdu.file_names.push(parse_file_name(v)?);
        }
        _ => {}
    }
    Some(())
}

fn parse_response(service: ConfirmedService, v: &[u8], pdu: &mut MmsPdu) -> Option<()> {
    match service {
        ConfirmedService::Read => {
            for e in ber::elements(v)? {
                match (e.tag.class, e.tag.number) {
                    (CLASS_CONTEXT, 0) => {
                        let (_, choice) = ber::parse(e.value).ok()?;
                        parse_variable_access(&choice, pdu)?;
                    }
                    (CLASS_CONTEXT, 1) => pdu.access_results = Some(e.value.to_vec()),
                    _ => {}
                }
            }
        }
        ConfirmedService::Write => {
            for e in ber::elements(v)? {
                match (e.tag.class, e.tag.number) {
                    (CLASS_CONTEXT, 0) => pdu.write_results.push(Some(ber::as_i64(e.value)?)),
                    (CLASS_CONTEXT, 1) => pdu.write_results.push(None),
                    _ => return None,
                }
            }
        }
        ConfirmedService::GetNameList => {
            for e in ber::elements(v)? {
                match (e.tag.class, e.tag.number) {
                    (CLASS_CONTEXT, 0) => {
                        for id in ber::elements(e.value)? {
                            pdu.identifiers.push(id.value.to_vec());
                        }
                    }
                    (CLASS_CONTEXT, 1) => pdu.more_follows = ber::as_bool(e.value),
                    _ => {}
                }
            }
        }
        ConfirmedService::Identify => {
            for e in ber::elements(v)? {
                match (e.tag.class, e.tag.number) {
                    (CLASS_CONTEXT, 0) => pdu.vendor = Some(e.value.to_vec()),
                    (CLASS_CONTEXT, 1) => pdu.model = Some(e.value.to_vec()),
                    (CLASS_CONTEXT, 2) => pdu.revision = Some(e.value.to_vec()),
                    _ => {}
                }
            }
        }
        ConfirmedService::GetNamedVariableListAttributes => {
            if let Some(list) = ber::find(v, CLASS_CONTEXT, 1) {
                parse_list_of_variable(list.value, pdu)?;
            }
        }
        ConfirmedService::FileDirectory => {
            for e in ber::elements(v)? {
                match (e.tag.class, e.tag.number) {
                    (CLASS_CONTEXT, 0) => {
                        let (_, entries) = ber::parse(e.value).ok()?;
                        for entry in ber::elements(entries.value)? {
                            if let Some(name) = ber::find(entry.value, CLASS_CONTEXT, 0) {
                                pdu.file_names.push(parse_file_name(name.value)?);
                            }
                        }
                    }
                    (CLASS_CONTEXT, 1) => pdu.more_follows = ber::as_bool(e.value),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Some(())
}

/// The invoke ID and the service of a confirmed request or response.
fn parse_confirmed(v: &[u8], request: bool, pdu: &mut MmsPdu) -> Option<()> {
    let mut e = ber::Elements::new(v);
    let id = e.next()?;
    if !id.tag.is(CLASS_UNIVERSAL, ber::TAG_INTEGER) {
        return None;
    }
    pdu.invoke_id = ber::as_u32(id.value);
    let mut service = e.next()?;
    if request && service.tag.is(CLASS_UNIVERSAL, ber::TAG_SEQUENCE) {
        // listOfModifier
        service = e.next()?;
    }
    if service.tag.class != CLASS_CONTEXT {
        return None;
    }
    let s = u8::try_from(service.tag.number)
        .ok()
        .and_then(ConfirmedService::from_u)?;
    pdu.confirmed_service = Some(s);
    if request {
        parse_request(s, service.value, pdu)
    } else {
        parse_response(s, service.value, pdu)
    }
}

fn parse_unconfirmed(v: &[u8], pdu: &mut MmsPdu) -> Option<()> {
    let (_, service) = ber::parse(v).ok()?;
    if service.tag.class != CLASS_CONTEXT {
        return None;
    }
    let s = u8::try_from(service.tag.number)
        .ok()
        .and_then(UnconfirmedService::from_u)?;
    pdu.unconfirmed_service = Some(s);
    if s == UnconfirmedService::InformationReport {
        let e = ber::elements(service.value)?;
        if e.len() != 2 || !e[1].tag.is(CLASS_CONTEXT, 0) {
            return None;
        }
        parse_variable_access(&e[0], pdu)?;
        pdu.access_results = Some(e[1].value.to_vec());
    }
    Some(())
}

fn parse_details(t: &Tlv<'_>, pdu: &mut MmsPdu) -> Option<()> {
    let v = t.value;
    match pdu.pdu_type {
        MmsPduType::ConfirmedRequest => parse_confirmed(v, true, pdu),
        MmsPduType::ConfirmedResponse => parse_confirmed(v, false, pdu),
        MmsPduType::ConfirmedError | MmsPduType::CancelError => {
            for e in ber::elements(v)? {
                match (e.tag.class, e.tag.number) {
                    (CLASS_CONTEXT, 0) => pdu.invoke_id = ber::as_u32(e.value),
                    (CLASS_CONTEXT, 1) if pdu.pdu_type == MmsPduType::CancelError => {
                        pdu.error = parse_service_error(e.value)
                    }
                    (CLASS_CONTEXT, 2) if pdu.pdu_type == MmsPduType::ConfirmedError => {
                        pdu.error = parse_service_error(e.value)
                    }
                    _ => {}
                }
            }
            pdu.error.as_ref().map(|_| ())
        }
        MmsPduType::Unconfirmed => parse_unconfirmed(v, pdu),
        MmsPduType::Reject => {
            let mut invoke_id = None;
            for e in ber::elements(v)? {
                if e.tag.class != CLASS_CONTEXT {
                    continue;
                }
                if e.tag.number == 0 {
                    invoke_id = ber::as_u32(e.value);
                } else {
                    pdu.reject = Some(Reject {
                        invoke_id,
                        pdu: e.tag.number,
                        code: ber::as_i64(e.value)?,
                    });
                }
            }
            pdu.invoke_id = invoke_id;
            pdu.reject.as_ref().map(|_| ())
        }
        MmsPduType::CancelRequest | MmsPduType::CancelResponse => {
            pdu.invoke_id = ber::as_u32(v);
            pdu.invoke_id.map(|_| ())
        }
        MmsPduType::InitiateRequest | MmsPduType::InitiateResponse => {
            pdu.initiate = Some(parse_initiate(v)?);
            Some(())
        }
        MmsPduType::InitiateError | MmsPduType::ConcludeError => {
            pdu.error = Some(parse_service_error(v)?);
            Some(())
        }
        MmsPduType::ConcludeRequest | MmsPduType::ConcludeResponse => Some(()),
    }
}

/// Parse a MMS PDU. None when the input does not start with one; the
/// PDU is marked malformed when its content could not all be read.
pub fn parse_mms_pdu(i: &[u8]) -> Option<MmsPdu> {
    let (_, t) = ber::parse(i).ok()?;
    if t.tag.class != CLASS_CONTEXT {
        return None;
    }
    let pdu_type = u8::try_from(t.tag.number)
        .ok()
        .and_then(MmsPduType::from_u)?;
    let mut pdu = MmsPdu::new(pdu_type);
    if parse_details(&t, &mut pdu).is_none() {
        pdu.malformed = true;
    }
    pdu.domain_refs = pdu
        .variables
        .iter()
        .chain(pdu.variable_lists.iter())
        .enumerate()
        .filter(|(_, n)| n.domain().is_some())
        .map(|(k, _)| k as u32)
        .collect();
    Some(pdu)
}

/// Whether the tag of a BER element is the one of a MMS PDU, which ACSE
/// APDUs, of the APPLICATION class, never have.
pub fn is_mms_pdu(t: &Tlv<'_>) -> bool {
    t.tag.class == CLASS_CONTEXT && t.tag.number <= MmsPduType::ConcludeError as u32
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mms::osi::tests::tlv;

    pub fn domain_name(domain: &str, item: &str) -> Vec<u8> {
        let mut v = tlv(&[0x1a], domain.as_bytes());
        v.extend(tlv(&[0x1a], item.as_bytes()));
        tlv(&[0xa1], &v)
    }

    /// listOfVariable of named variables.
    pub fn list_of_variable(names: &[Vec<u8>]) -> Vec<u8> {
        let mut v = Vec::new();
        for n in names {
            v.extend(tlv(&[0x30], &tlv(&[0xa0], n)));
        }
        tlv(&[0xa0], &v)
    }

    pub fn confirmed_request(invoke_id: u8, service: &[u8]) -> Vec<u8> {
        let mut v = tlv(&[0x02], &[invoke_id]);
        v.extend_from_slice(service);
        tlv(&[0xa0], &v)
    }

    /// The write of an IEC 61850 Operate, with a boolean ctlVal.
    pub fn write_operate(invoke_id: u8) -> Vec<u8> {
        let name = domain_name("IED1CTRL", "CSWI1$CO$Pos$Oper");
        let mut oper = tlv(&[0x83], &[0x01]);
        oper.extend(tlv(&[0x91], &[0x6b, 0x23, 0xb2, 0xa0, 0, 0, 0, 0x0a]));
        let mut w = list_of_variable(&[name]);
        w.extend(tlv(&[0xa0], &tlv(&[0xa2], &oper)));
        confirmed_request(invoke_id, &tlv(&[0xa5], &w))
    }

    #[test]
    fn test_write_operate() {
        let pdu = parse_mms_pdu(&write_operate(7)).unwrap();
        assert!(!pdu.malformed);
        assert_eq!(pdu.pdu_type, MmsPduType::ConfirmedRequest);
        assert_eq!(pdu.invoke_id, Some(7));
        assert_eq!(pdu.confirmed_service, Some(ConfirmedService::Write));
        assert_eq!(
            pdu.variables,
            vec![ObjectName::Domain {
                domain: b"IED1CTRL".to_vec(),
                item: b"CSWI1$CO$Pos$Oper".to_vec()
            }]
        );
        assert!(pdu.data.is_some());
        assert_eq!(pdu.application(), Some(Application::Iec61850));
    }

    #[test]
    fn test_read_tase2() {
        let names = [
            tlv(&[0x80], b"TASE2_Version"),
            tlv(&[0x80], b"Supported_Features"),
        ];
        let read = tlv(&[0xa4], &tlv(&[0xa1], &list_of_variable(&names)));
        let pdu = parse_mms_pdu(&confirmed_request(1, &read)).unwrap();
        assert!(!pdu.malformed);
        assert_eq!(pdu.confirmed_service, Some(ConfirmedService::Read));
        assert_eq!(pdu.variables.len(), 2);
        assert_eq!(pdu.application(), Some(Application::Tase2));
    }

    #[test]
    fn test_names_by_index() {
        // Define a list in domain LD2 of a VMD-specific variable and two
        // variables of domain LD1.
        let names = [
            tlv(&[0x80], b"TASE2_Version"),
            domain_name("LD1", "A"),
            domain_name("LD1", "B"),
        ];
        let mut define = tlv(&[0xa1], &{
            let mut v = tlv(&[0x1a], b"LD2");
            v.extend(tlv(&[0x1a], b"DS1"));
            v
        });
        define.extend(list_of_variable(&names));
        let pdu = parse_mms_pdu(&confirmed_request(5, &tlv(&[0xab], &define))).unwrap();
        assert!(!pdu.malformed);
        let items: Vec<&[u8]> = (0..5)
            .map_while(|i| pdu.name_at(i).map(|n| n.item()))
            .collect();
        assert_eq!(items, vec![&b"TASE2_Version"[..], b"A", b"B", b"DS1"]);
        let domains: Vec<&[u8]> = (0..5).map_while(|i| pdu.domain_at(i)).collect();
        assert_eq!(domains, vec![&b"LD1"[..], b"LD1", b"LD2"]);

        // A name list request of domain scope adds its domain last.
        let mut req = tlv(&[0xa0], &tlv(&[0x80], &[0]));
        req.extend(tlv(&[0xa1], &tlv(&[0x81], b"BT_CC_A")));
        let pdu = parse_mms_pdu(&confirmed_request(6, &tlv(&[0xa1], &req))).unwrap();
        assert_eq!(pdu.domain_at(0), Some(&b"BT_CC_A"[..]));
        assert_eq!(pdu.domain_at(1), None);
        assert!(pdu.name_at(0).is_none());
    }

    #[test]
    fn test_write_response() {
        let mut v = tlv(&[0x02], &[7]);
        let mut results = tlv(&[0x81], &[]);
        results.extend(tlv(&[0x80], &[0x03]));
        v.extend(tlv(&[0xa5], &results));
        let pdu = parse_mms_pdu(&tlv(&[0xa1], &v)).unwrap();
        assert!(!pdu.malformed);
        assert_eq!(pdu.write_results, vec![None, Some(3)]);
    }

    #[test]
    fn test_get_name_list() {
        let mut req = tlv(&[0xa0], &tlv(&[0x80], &[9]));
        req.extend(tlv(&[0xa1], &tlv(&[0x80], &[])));
        let pdu = parse_mms_pdu(&confirmed_request(2, &tlv(&[0xa1], &req))).unwrap();
        assert!(!pdu.malformed);
        assert_eq!(pdu.object_class, Some(9));
        assert_eq!(pdu.object_scope, Some(ObjectScope::Vmd));

        let mut ids = tlv(&[0x1a], b"IED1CTRL");
        ids.extend(tlv(&[0x1a], b"IED1PROT"));
        let mut resp = tlv(&[0xa0], &ids);
        resp.extend(tlv(&[0x81], &[0x00]));
        let mut v = tlv(&[0x02], &[2]);
        v.extend(tlv(&[0xa1], &resp));
        let pdu = parse_mms_pdu(&tlv(&[0xa1], &v)).unwrap();
        assert_eq!(pdu.identifiers.len(), 2);
        assert_eq!(pdu.more_follows, Some(false));
    }

    #[test]
    fn test_file_services() {
        let name = tlv(&[0xa0], &tlv(&[0x19], b"/COMTRADE/fault.cfg"));
        let mut open = name.clone();
        open.extend(tlv(&[0x81], &[0]));
        let pdu = parse_mms_pdu(&confirmed_request(3, &tlv(&[0xbf, 0x48], &open))).unwrap();
        assert!(!pdu.malformed);
        assert_eq!(pdu.confirmed_service, Some(ConfirmedService::FileOpen));
        assert_eq!(pdu.file_names, vec![b"/COMTRADE/fault.cfg".to_vec()]);
        let delete = tlv(&[0x19], b"fw.bin");
        let pdu = parse_mms_pdu(&confirmed_request(4, &tlv(&[0xbf, 0x4c], &delete))).unwrap();
        assert_eq!(pdu.confirmed_service, Some(ConfirmedService::FileDelete));
        assert_eq!(pdu.file_names, vec![b"fw.bin".to_vec()]);
    }

    #[test]
    fn test_errors() {
        // Confirmed error: access, object-access-denied.
        let mut v = tlv(&[0x80], &[5]);
        v.extend(tlv(&[0xa2], &tlv(&[0xa0], &tlv(&[0x87], &[3]))));
        let pdu = parse_mms_pdu(&tlv(&[0xa2], &v)).unwrap();
        assert!(!pdu.malformed);
        assert_eq!(pdu.invoke_id, Some(5));
        assert_eq!(pdu.error, Some(ServiceError { class: 7, code: 3 }));
        // Reject of a confirmed request, unrecognized service.
        let mut v = tlv(&[0x80], &[6]);
        v.extend(tlv(&[0x81], &[1]));
        let pdu = parse_mms_pdu(&tlv(&[0xa4], &v)).unwrap();
        assert_eq!(
            pdu.reject,
            Some(Reject {
                invoke_id: Some(6),
                pdu: 1,
                code: 1
            })
        );
    }

    #[test]
    fn test_initiate() {
        let mut detail = tlv(&[0x80], &[1]);
        detail.extend(tlv(&[0x81], &[0x05, 0xf1, 0x00]));
        detail.extend(tlv(&[0x82], &[0x03, 0xee, 0x1c]));
        let mut v = tlv(&[0x80], &[0x00, 0xfd, 0xe8]);
        v.extend(tlv(&[0x81], &[5]));
        v.extend(tlv(&[0x82], &[5]));
        v.extend(tlv(&[0x83], &[10]));
        v.extend(tlv(&[0xa4], &detail));
        let pdu = parse_mms_pdu(&tlv(&[0xa8], &v)).unwrap();
        assert!(!pdu.malformed);
        let init = pdu.initiate.unwrap();
        assert_eq!(init.local_detail, Some(65000));
        assert_eq!(init.max_serv_outstanding_calling, Some(5));
        assert_eq!(init.nesting_level, Some(10));
        assert_eq!(init.version, Some(1));
    }

    #[test]
    fn test_malformed() {
        // A write without values.
        let w = list_of_variable(&[domain_name("IED1CTRL", "CSWI1$CO$Pos$Oper")]);
        let pdu = parse_mms_pdu(&confirmed_request(1, &tlv(&[0xa5], &w))).unwrap();
        assert!(pdu.malformed);
        // An unknown confirmed service.
        let pdu = parse_mms_pdu(&confirmed_request(1, &tlv(&[0xbf, 0x63], &[]))).unwrap();
        assert!(pdu.malformed);
        assert_eq!(parse_mms_pdu(&[0x60, 0x00]), None);
        assert_eq!(parse_mms_pdu(&[0xae, 0x00]), None);
    }

    #[test]
    fn test_application_of() {
        assert_eq!(
            application_of(b"LLN0$ST$Mod$stVal"),
            Some(Application::Iec61850)
        );
        assert_eq!(
            application_of(b"LLN0$BR$brcb01"),
            Some(Application::Iec61850)
        );
        assert_eq!(
            application_of(b"Bilateral_Table_ID"),
            Some(Application::Tase2)
        );
        assert_eq!(application_of(b"LLN0"), None);
        assert_eq!(application_of(b"$ST$x"), None);
        assert_eq!(application_of(b"A$XX$y"), None);
    }
}
