//! The open connections of a listener, and the choice of the connection to close
//! when there are too many.
//!
//! A connection counts as a stranger until it is recognized: its client has
//! authenticated, or its request needs no authentication. A newer connection can
//! displace a stranger, but not a recognized connection, so strangers can't keep
//! clients out by holding connections open. An authenticated client can't do so either:
//! connections beyond its share still count as strangers. If all places are protected,
//! new connections are refused.
//!
//! An address that reaches its own limit loses its oldest stranger. At the overall
//! limit, the address with the most strangers does. A client that opens many
//! connections in a short time therefore displaces mostly its own, and not those of a
//! client that has just connected and hasn't had time to authenticate.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Notify, watch};

use crate::auth::Client;

pub(crate) struct Connections {
    most: usize,
    /// The maximum for one address, if there is such a limit.
    most_of_address: Option<usize>,
    /// The maximum number of connections of one client that can't be displaced.
    most_of_client: usize,
    open: Mutex<Open>,
    /// The number of connections whose task still runs, including displaced ones.
    running: watch::Sender<usize>,
}

/// The open connections by number. Newer connections have higher numbers.
#[derive(Default)]
struct Open {
    next: u64,
    all: HashMap<u64, One>,
    /// The connections by address. Connections of a Unix socket have no address,
    /// and are counted together under `None`.
    addresses: HashMap<Option<IpAddr>, OfAddress>,
    /// The addresses that have strangers, ordered by [`OfAddress::rank`]. The
    /// address with the most strangers is found without a search through all of
    /// them.
    crowds: BTreeSet<(Rank, Option<IpAddr>)>,
    /// The number of connections of each client that can't be displaced.
    clients: HashMap<Client, usize>,
}

struct One {
    address: Option<IpAddr>,
    displaced: Arc<Notify>,
    /// The client, if it's authenticated and the connection can't be displaced.
    client: Option<Client>,
}

#[derive(Default)]
struct OfAddress {
    open: usize,
    strangers: BTreeSet<u64>,
}

/// The number of strangers, and the oldest one. Of two addresses with the same
/// number, the one with the older stranger ranks higher.
type Rank = (usize, Reverse<u64>);

impl OfAddress {
    fn rank(&self) -> Option<Rank> {
        Some((self.strangers.len(), Reverse(*self.strangers.first()?)))
    }
}

impl Open {
    /// Changes the counts of an address, and updates its rank.
    fn change(&mut self, address: Option<IpAddr>, change: impl FnOnce(&mut OfAddress)) {
        let of_address = self.addresses.entry(address).or_default();
        let before = of_address.rank();
        change(of_address);
        let after = of_address.rank();
        if of_address.open == 0 {
            self.addresses.remove(&address);
        }
        if before != after {
            before.map(|rank| self.crowds.remove(&(rank, address)));
            after.map(|rank| self.crowds.insert((rank, address)));
        }
    }

    fn add(&mut self, address: Option<IpAddr>, displaced: Arc<Notify>) -> u64 {
        let number = self.next;
        self.next += 1;
        self.all.insert(number, One { address, displaced, client: None });
        self.change(address, |of_address| {
            of_address.open += 1;
            of_address.strangers.insert(number);
        });
        number
    }

    /// Protects a connection from being displaced, and returns whether it's
    /// protected. A client that already has `most` protected connections gets
    /// `false`, and the connection stays a stranger.
    fn recognize(&mut self, number: u64, client: Option<&Client>, most: usize) -> bool {
        if let (Some(client), Some(one)) = (client, self.all.get_mut(&number)) {
            let count = self.clients.entry(client.clone()).or_default();
            if *count >= most {
                return false;
            }
            *count += 1;
            one.client = Some(client.clone());
        }
        if let Some(address) = self.all.get(&number).map(|one| one.address) {
            self.change(address, |of_address| {
                of_address.strangers.remove(&number);
            });
        }
        true
    }

    /// Removes a connection. Does nothing if the connection was displaced, because
    /// it's already removed.
    fn remove(&mut self, number: u64) -> Option<One> {
        let one = self.all.remove(&number)?;
        if let Some(client) = &one.client
            && let Some(count) = self.clients.get_mut(client)
        {
            *count -= 1;
            if *count == 0 {
                self.clients.remove(client);
            }
        }
        self.change(one.address, |of_address| {
            of_address.open -= 1;
            of_address.strangers.remove(&number);
        });
        Some(one)
    }

    /// Frees a place and signals the connection's task to close. Returns `false`
    /// if the connection is absent.
    fn displace(&mut self, number: Option<u64>) -> bool {
        let one = number.and_then(|number| self.remove(number));
        one.map(|one| one.displaced.notify_one()).is_some()
    }
}

/// The result of a new connection.
pub(crate) struct Opened {
    /// The connection's place, or `None` if there's no room.
    pub place: Option<Place>,
    /// Whether another connection was displaced and told to close.
    pub has_displaced: bool,
}

impl Connections {
    pub fn new(most: usize, most_of_address: Option<usize>, most_of_client: usize) -> Arc<Self> {
        let (running, _) = watch::channel(0);
        Arc::new(Connections { most, most_of_address, most_of_client, open: Mutex::default(), running })
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Finds a place for a new connection. If its address has too many connections,
    /// displaces the oldest stranger of that address. If there are too many in
    /// total, displaces the oldest stranger of the address with the most strangers.
    pub fn enter(self: &Arc<Self>, address: Option<IpAddr>) -> Opened {
        let address = address.map(group);
        let mut open = self.open();
        let mut has_displaced = false;
        if let (Some(_), Some(most)) = (address, self.most_of_address)
            && let Some(of_address) = open.addresses.get(&address)
            && of_address.open >= most
        {
            let oldest = of_address.strangers.first().copied();
            if !open.displace(oldest) {
                return Opened { place: None, has_displaced };
            }
            has_displaced = true;
        }
        if open.all.len() >= self.most {
            let oldest = open.crowds.last().map(|((_, Reverse(oldest)), _)| *oldest);
            if !open.displace(oldest) {
                return Opened { place: None, has_displaced };
            }
            has_displaced = true;
        }
        let displaced = Arc::new(Notify::new());
        let number = open.add(address, Arc::clone(&displaced));
        self.running.send_modify(|running| *running += 1);
        let place =
            Place { connections: Arc::clone(self), number, address, displaced, is_known: AtomicBool::new(false) };
        Opened { place: Some(place), has_displaced }
    }

    /// Returns the number of connections that still run.
    pub fn running(&self) -> usize {
        *self.running.borrow()
    }

    /// Returns the number of open connections that can't be displaced.
    #[cfg(test)]
    pub fn protected(&self) -> usize {
        let open = self.open();
        open.all.len() - open.addresses.values().map(|of_address| of_address.strangers.len()).sum::<usize>()
    }

    /// Waits until no connection runs.
    pub async fn end(&self) {
        // The sender is in `self`, so this can't fail.
        let _ = self.running.subscribe().wait_for(|running| *running == 0).await;
    }
}

/// Returns the address under which a client is counted. For IPv6, it's the network
/// of 64 bits, because a single machine can use all addresses in such a network.
fn group(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    }
}

/// The place of an open connection. Dropping it frees the place.
pub(crate) struct Place {
    connections: Arc<Connections>,
    number: u64,
    address: Option<IpAddr>,
    displaced: Arc<Notify>,
    is_known: AtomicBool,
}

impl Place {
    /// Marks the client as recognized, so that this connection isn't displaced,
    /// unless the client already has its share. Pass `None` if the listener
    /// requires no authentication.
    pub fn recognize(&self, client: Option<&Client>) {
        if !self.is_known.load(Relaxed) {
            let is_known = self.connections.open().recognize(self.number, client, self.connections.most_of_client);
            self.is_known.store(is_known, Relaxed);
        }
    }

    /// Returns the client's address, or its IPv6 network.
    pub fn address(&self) -> Option<IpAddr> {
        self.address
    }

    /// Waits until a newer connection has taken this place. This connection must
    /// then close.
    pub async fn displaced(&self) {
        self.displaced.notified().await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.connections.open().remove(self.number);
        self.connections.running.send_modify(|running| *running -= 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_displaced(place: &Place) -> bool {
        !place.connections.open().all.contains_key(&place.number)
    }

    fn enter(connections: &Arc<Connections>, address: &str) -> Option<Place> {
        connections.enter(Some(address.parse().unwrap())).place
    }

    #[test]
    fn the_oldest_stranger_goes_first() {
        let connections = Connections::new(3, None, 3);
        let places: Vec<Place> = (0..3).map(|_| connections.enter(None).place.unwrap()).collect();
        places[0].recognize(None);
        let new = connections.enter(None);
        assert!(new.has_displaced);
        assert_eq!(places.iter().map(is_displaced).collect::<Vec<_>>(), [false, true, false]);
        new.place.as_ref().unwrap().recognize(None);
        places[2].recognize(None);
        // All connections are recognized, so there's no place until one ends.
        let refused = connections.enter(None);
        assert!(refused.place.is_none() && !refused.has_displaced);
        assert_eq!(connections.running(), 4);
        drop(places);
        assert_eq!(connections.running(), 1);
        assert!(!connections.enter(None).has_displaced);
        drop(new);
        let open = connections.open();
        assert!(open.all.is_empty() && open.crowds.is_empty() && open.addresses.is_empty());
    }

    #[test]
    fn an_address_displaces_its_own() {
        let connections = Connections::new(5, Some(2), 5);
        let other = enter(&connections, "192.0.2.1").unwrap();
        let first = enter(&connections, "192.0.2.2").unwrap();
        // The same address, in the form that an IPv6 listener reports.
        let second = enter(&connections, "::ffff:192.0.2.2").unwrap();
        let third = enter(&connections, "192.0.2.2").unwrap();
        assert!(is_displaced(&first) && !is_displaced(&second) && !is_displaced(&other));
        second.recognize(None);
        third.recognize(None);
        assert!(enter(&connections, "192.0.2.2").is_none());
        assert!(!is_displaced(&other));
        // The address has room again when a connection ends.
        drop(third);
        assert!(enter(&connections, "192.0.2.2").is_some());
        // All IPv6 addresses in a network of 64 bits count as one address.
        let _held = [enter(&connections, "2001:db8::1"), enter(&connections, "2001:db8::2")].map(|place| {
            let place = place.unwrap();
            place.recognize(None);
            place
        });
        assert!(enter(&connections, "2001:db8::3").is_none());
        assert!(enter(&connections, "2001:db8:0:1::1").is_some());
    }

    /// A client can have several addresses, such as one for IPv4 and one for IPv6.
    #[test]
    fn a_client_keeps_its_share() {
        let connections = Connections::new(4, None, 2);
        let (one, other) = (Client::Token("one".into()), Client::Token("other".into()));
        let mut places: Vec<Place> = (0..4).map(|_| connections.enter(None).place.unwrap()).collect();
        for place in &places {
            // Recognizing a connection twice counts it once.
            place.recognize(Some(&one));
            place.recognize(Some(&one));
        }
        let new = connections.enter(None).place.unwrap();
        new.recognize(Some(&other));
        assert_eq!(places.iter().map(is_displaced).collect::<Vec<_>>(), [false, false, true, false]);
        // When a connection ends, the next request on another connection of the
        // client takes over its share.
        places.remove(0);
        places[2].recognize(Some(&one));
        assert!(connections.open().crowds.is_empty());
        drop((places, new));
        assert!(connections.open().clients.is_empty());
    }

    /// A client that connects needs a round trip to authenticate. During that time,
    /// strangers from a few addresses must not take its place, however many
    /// connections they open.
    #[test]
    fn a_flood_displaces_its_own() {
        let connections = Connections::new(8, Some(8), 4);
        let flood = |many: usize| -> Vec<Place> {
            let addresses = ["192.0.2.1", "2001:db8::1"].into_iter().cycle();
            addresses.take(many).filter_map(|address| enter(&connections, address)).collect()
        };
        let mut held = flood(8);
        let new = enter(&connections, "192.0.2.3").unwrap();
        held.extend(flood(1000));
        assert!(!is_displaced(&new) && connections.open().all.len() == 8);
        // Seven strangers remain across two addresses. The address with four
        // loses its oldest stranger when another client connects.
        new.recognize(None);
        let first = held.iter().position(|place| !is_displaced(place)).unwrap();
        let other = enter(&connections, "192.0.2.4").unwrap();
        assert!(is_displaced(&held[first]) && !is_displaced(&other));
        drop((held, new, other));
        let open = connections.open();
        assert!(open.all.is_empty() && open.crowds.is_empty() && open.addresses.is_empty());
    }
}
