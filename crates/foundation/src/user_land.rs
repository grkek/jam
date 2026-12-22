//! Local bootstrap protocol. Authority comes from the sender and its generation,
//! never from a tag or from the role number in a message.
use crate::{name::Name, tag::Tag};

/// Protocol namespace (`"UL"` in ASCII) for User-Land IPC messages.
pub const PROTOCOL: u16 = 0x554c;

/// EL1 root of the supervision tree.
pub const KERNEL_STEWARD: Name = Name::from_static("Local.Host.KernelSteward");
/// EL0 parent of Genesis.
pub const SYSTEM_STEWARD: Name = Name::from_static("Local.Host.SystemSteward");

/// The parent assigns a role only after installing a watch.
pub const START: Tag = Tag::new(PROTOCOL, 1);
/// Genesis publishes a name with the packed target as correlation.
pub const BIND: Tag = Tag::new(PROTOCOL, 2);
/// Ask the registry for the address bound to a service name.
pub const LOOKUP: Tag = Tag::new(PROTOCOL, 3);
/// Reply to a lookup, echoing its correlation.
pub const RESOLVED: Tag = Tag::new(PROTOCOL, 4);
/// Request a node statistics snapshot.
pub const SNAPSHOT: Tag = Tag::new(PROTOCOL, 5);
/// A versioned statistics record.
pub const STATISTICS: Tag = Tag::new(PROTOCOL, 6);
/// Genesis has verified a round trip through both services.
pub const READY: Tag = Tag::new(PROTOCOL, 7);
/// Used only by the recovery image, and only from an actor's parent.
pub const CRASH: Tag = Tag::new(PROTOCOL, 8);
/// A diagnostic from the system steward to the kernel steward.
pub const STATUS: Tag = Tag::new(PROTOCOL, 9);

/// Role of the root user actor.
pub const SYSTEM: u64 = 1;
/// Role of the service supervisor.
pub const GENESIS: u64 = 2;
/// Role of the scoped registry.
pub const REGISTRY: u64 = 3;
/// Role of the statistics service.
pub const OBSERVATORY: u64 = 4;
/// Registry key used by the statistics service.
pub const OBSERVATORY_NAME: Name = Name::from_static("Local.Host.Observatory");
/// First health check passed.
pub const ONLINE: u64 = 1;
/// A new service answered through the original registry.
pub const REPAIRED: u64 = 2;
/// The replacement Genesis has started a fresh, responsive service tree.
pub const REBUILT: u64 = 3;
/// Bootstrap key resolved by Genesis and Registry.
pub const REGISTRY_NAME: Name = Name::from_static("Local.Host.Registry");
/// Role of the mule service.
pub const MULE: u64 = 7;
/// Registry key used by the mule service.
pub const MULE_NAME: Name = Name::from_static("Local.Host.Mule");

/// Remove a name only if the target still matches the supplied generation.
pub const UNBIND: Tag = Tag::new(PROTOCOL, 10);
/// Write result. Payload is one little-endian `SystemCallStatus` number.
pub const BINDING_RESULT: Tag = Tag::new(PROTOCOL, 11);
/// Opaque test transport between Kernel Steward and System Steward.
pub const DISCOVERY_LINK: Tag = Tag::new(PROTOCOL, 12);
/// Tag for ping messages sent from the ping service to the genesis actor.
pub const PING: Tag = Tag::new(PROTOCOL, 13);
/// Tag for pong messages sent from the genesis actor to the ping service.
pub const PONG: Tag = Tag::new(PROTOCOL, 14);

/// Ask System Steward for an authenticated export.
pub const REMOTE_LOOKUP: Tag = Tag::new(PROTOCOL, 13);
/// Serialized remote address or an empty miss.
pub const REMOTE_RESOLVED: Tag = Tag::new(PROTOCOL, 14);
/// Local application to System Steward.
pub const OUTBOUND: Tag = Tag::new(PROTOCOL, 15);
/// System Steward to recipient. The inner tag has no local authority.
pub const INBOUND: Tag = Tag::new(PROTOCOL, 16);
/// Compare an already resolved local generation against remote replicas.
pub const COMPARE_PROVIDER: Tag = Tag::new(PROTOCOL, 17);
/// Maximum public aliases in an atomic discovery snapshot.
pub const EXPORT_LIMIT: usize = 8;
/// One application record fits in a signed Ethernet packet.
pub const REMOTE_PAYLOAD_LIMIT: usize = 1024;

/// QEMU drill capacity. Independent of the native node identifier space.
pub const STATION_LIMIT: usize = (crate::messaging::MAXIMUM_PAYLOAD_BYTE_COUNT - 41) / 33;
/// Peer datagram correlations live above all private launcher controls.
pub const STATION_BASE: u64 = 256;
/// Versioned private provisioning header, epoch, index, root and ordered pins.
pub const PROVISIONING_LIMIT: usize = 41 + 33 * STATION_LIMIT;
