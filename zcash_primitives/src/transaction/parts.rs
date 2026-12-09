//! Representations of the protocol-specific bundles in a transaction.

use core::{convert::Infallible, marker::PhantomData};

use transparent::bundle::{Authorization, Bundle};
use zcash_protocol::value::{ZatBalance, Zatoshis};

use super::components::sprout;

/// The representation selected for each protocol-specific transaction slot.
///
/// Implementations must keep committed bundle effects stable while a transaction holds a
/// cached identifier. This includes effects stored behind shared handles or interior
/// mutability. Codec and digest implementations for a representation must agree on its
/// canonical encoding.
pub trait Bundles {
    /// The transparent bundle representation.
    type Transparent: TransparentPart;
    /// The Sprout bundle representation.
    type Sprout: SproutPart;
    /// The Sapling bundle representation.
    type Sapling: SaplingPart;
    /// The Orchard bundle representation.
    type Orchard: OrchardPart;
    /// The Ironwood bundle representation.
    type Ironwood: IronwoodPart;
}

/// A selection of parts in transparent, Sprout, Sapling, Orchard, Ironwood order.
pub struct BundleSet<T, Sp, Sa, O, I>(PhantomData<(T, Sp, Sa, O, I)>);

impl<T: TransparentPart, Sp: SproutPart, Sa: SaplingPart, O: OrchardPart, I: IronwoodPart> Bundles
    for BundleSet<T, Sp, Sa, O, I>
{
    type Transparent = T;
    type Sprout = Sp;
    type Sapling = Sa;
    type Orchard = O;
    type Ironwood = I;
}

/// The representation of the transparent slot.
pub trait TransparentPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// The representation of the Sprout slot.
pub trait SproutPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// The representation of the Sapling slot.
pub trait SaplingPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// The representation of the Orchard slot.
pub trait OrchardPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// The representation of the Ironwood slot.
pub trait IronwoodPart {
    /// The value stored in a present slot.
    type Bundle;
}

/// A slot that cannot hold a bundle.
pub struct Absent;

impl TransparentPart for Absent {
    type Bundle = Infallible;
}

impl SproutPart for Absent {
    type Bundle = Infallible;
}

impl SaplingPart for Absent {
    type Bundle = Infallible;
}

impl OrchardPart for Absent {
    type Bundle = Infallible;
}

impl IronwoodPart for Absent {
    type Bundle = Infallible;
}

/// Native transparent bundles with authorization `A`.
pub struct Transparent<A>(PhantomData<A>);

impl<A: Authorization> TransparentPart for Transparent<A> {
    type Bundle = Bundle<A, Zatoshis>;
}

/// Native Sprout bundles.
pub struct Sprout;

impl SproutPart for Sprout {
    type Bundle = sprout::Bundle;
}

/// Native Sapling bundles with authorization `A`.
pub struct Sapling<A>(PhantomData<A>);

impl<A: sapling::bundle::Authorization> SaplingPart for Sapling<A> {
    type Bundle = sapling::Bundle<A, ZatBalance>;
}

/// Native Orchard bundles with authorization `A`.
pub struct Orchard<A>(PhantomData<A>);

impl<A: orchard::bundle::Authorization> OrchardPart for Orchard<A> {
    type Bundle = orchard::Bundle<A, ZatBalance>;
}

/// Native Ironwood bundles with authorization `A`.
pub struct Ironwood<A>(PhantomData<A>);

impl<A: orchard::bundle::Authorization> IronwoodPart for Ironwood<A> {
    type Bundle = orchard::Bundle<A, ZatBalance>;
}

/// All native bundle representations for transaction authorization `A`.
pub type NativeBundles<A> = BundleSet<
    Transparent<<A as super::Authorization>::TransparentAuth>,
    Sprout,
    Sapling<<A as super::Authorization>::SaplingAuth>,
    Orchard<<A as super::Authorization>::OrchardAuth>,
    Ironwood<<A as super::Authorization>::OrchardAuth>,
>;
