//! The policy decision point, which loads its policies once and then evaluates
//! any number of requests.

use std::cell::OnceCell;
use std::sync::Arc;

use roxmltree::Document;

use crate::budget::Budget;
use crate::combine::{Extent, Verdict};
use crate::context::{AttributeProvider, Call, Context, CurrentTime};
use crate::error::{BudgetExceeded, LoadError, LoadErrorKind, PolicyDocument, Status};
use crate::evaluate::Evaluator;
use crate::extension::{CustomDataType, CustomFunction, CustomType, Extensions};
use crate::load::{BrokenReferences, Loaded, Loader, Source};
use crate::model::{AttributeTable, Combining, Effect, PolicyName, PolicyNode, PolicySet};
use crate::multiple::{self, Combined, IndividualRequest, Part, ResourceHierarchy, Split};
use crate::policy_index::{INDEXED_FROM, Indexer};
use crate::provide::{self, PolicyProvider};
use crate::request::Request;
use crate::response::{Decision, Outcome, Response};
use crate::xml::{Limits, parse};

/// The default step limit for one call: 10,000,000.
///
/// Each rule, match, expression, and value that is evaluated counts as a step,
/// and long strings count as more. Rules and policies that an index skips don't
/// count. Change the limit with [`PdpBuilder::budget`].
pub const DEFAULT_BUDGET: u64 = 10_000_000;

/// Builds a [`Pdp`] from policies and settings.
///
/// Create one with [`Pdp::builder`]. At least one root is required, from
/// [`root`](PdpBuilder::root) or from [`PolicyProvider::roots`].
///
/// # Examples
///
/// ```
/// use xacml_rust::{Limits, Pdp};
///
/// let mut limits = Limits::requests();
/// limits.document_bytes = 100_000;
/// let pdp = Pdp::builder()
///     .root(include_str!("../tests/data/team.xml"))
///     .request_limits(limits)
///     .budget(1_000_000)
///     .build()?;
/// # Ok::<(), xacml_rust::LoadError>(())
/// ```
pub struct PdpBuilder {
    roots: Vec<String>,
    combining: Option<Combining>,
    library: Vec<String>,
    limits: Limits,
    request_limits: Limits,
    broken: BrokenReferences,
    budget: Option<u64>,
    index_from: Option<usize>,
    plain_bags: bool,
    policies: Option<Box<dyn PolicyProvider>>,
    current_time: CurrentTime,
    provider: Option<Arc<dyn AttributeProvider>>,
    hierarchy: Option<Arc<dyn ResourceHierarchy>>,
    types: Vec<CustomType>,
    functions: Vec<Arc<dyn CustomFunction>>,
}

impl Default for PdpBuilder {
    fn default() -> Self {
        PdpBuilder {
            roots: Vec::new(),
            combining: None,
            library: Vec::new(),
            limits: Limits::policies(),
            request_limits: Limits::requests(),
            broken: BrokenReferences::default(),
            budget: None,
            index_from: None,
            plain_bags: false,
            policies: None,
            current_time: CurrentTime::default(),
            provider: None,
            hierarchy: None,
            types: Vec::new(),
            functions: Vec::new(),
        }
    }
}

impl PdpBuilder {
    /// Adds a `<Policy>` or `<PolicySet>` document to evaluate.
    ///
    /// If you add more than one,
    /// [`combine_roots`](PdpBuilder::combine_roots) is required.
    #[must_use]
    pub fn root(mut self, xml: impl Into<String>) -> Self {
        self.roots.push(xml.into());
        self
    }

    /// Sets the policy-combining algorithm for several roots (section 7.17).
    ///
    /// It has no effect if there is only one root.
    #[must_use]
    pub fn combine_roots(mut self, algorithm: Combining) -> Self {
        self.combining = Some(algorithm);
        self
    }

    /// Adds a `<Policy>` or `<PolicySet>` document that `PolicyIdReference` and
    /// `PolicySetIdReference` can refer to.
    ///
    /// References resolve to documents added with this method and to those of the
    /// [`policy_provider`](PdpBuilder::policy_provider), not to roots or to
    /// policies nested in a policy set. `build` also checks documents that nothing
    /// refers to.
    #[must_use]
    pub fn reference(mut self, xml: impl Into<String>) -> Self {
        self.library.push(xml.into());
        self
    }

    /// Sets the [`PolicyProvider`] that supplies policies while they load, for
    /// example a [`PolicyFolder`](crate::PolicyFolder).
    ///
    /// - Its [`roots`](PolicyProvider::roots) are evaluated after those added with
    ///   [`root`](PdpBuilder::root).
    /// - It's asked for each policy that a loaded document refers to, unless a
    ///   document of the same kind (`<Policy>` or `<PolicySet>`) with that ID was
    ///   added with [`reference`](PdpBuilder::reference). Such a reference never
    ///   resolves to a policy of the provider, in any version.
    #[must_use]
    pub fn policy_provider(mut self, provider: impl PolicyProvider + 'static) -> Self {
        self.policies = Some(Box::new(provider));
        self
    }

    /// Sets how to handle a policy reference that can't be resolved.
    ///
    /// Defaults to [`BrokenReferences::Refuse`].
    #[must_use]
    pub fn broken_references(mut self, broken: BrokenReferences) -> Self {
        self.broken = broken;
        self
    }

    /// Sets the limits for each policy document. Defaults to
    /// [`Limits::policies`].
    #[must_use]
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the limits for each XML or JSON request. Defaults to [`Limits::requests`].
    #[must_use]
    pub fn request_limits(mut self, limits: Limits) -> Self {
        self.request_limits = limits;
        self
    }

    /// Sets the maximum number of steps for one call. Defaults to
    /// [`DEFAULT_BUDGET`].
    ///
    /// A call that exceeds it returns [`BudgetExceeded`].
    #[must_use]
    pub fn budget(mut self, steps: u64) -> Self {
        self.budget = Some(steps);
        self
    }

    /// Sets the minimum number of sibling rules or policies to index, for tests.
    /// `usize::MAX` disables the index. The index only changes
    /// [`Outcome::steps`], and therefore also whether a call exceeds its
    /// budget.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn index_from(mut self, children: usize) -> Self {
        self.index_from = Some(children);
        self
    }

    /// Disables the index of attribute values, for tests. Every search compares
    /// the values one by one.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn plain_bags(mut self, plain: bool) -> Self {
        self.plain_bags = plain;
        self
    }

    /// Sets where `current-time`, `current-date`, and `current-dateTime` come
    /// from. Defaults to [`CurrentTime::RequestOrSystem`].
    ///
    /// Use [`CurrentTime::System`] if the client can write attributes of the
    /// request. It could otherwise choose the time that a policy compares.
    ///
    /// # Examples
    ///
    /// ```
    /// use xacml_rust::{CurrentTime, Pdp};
    ///
    /// let pdp = Pdp::builder()
    ///     .root(include_str!("../tests/data/team.xml"))
    ///     .current_time(CurrentTime::System)
    ///     .build()?;
    /// # Ok::<(), xacml_rust::LoadError>(())
    /// ```
    #[must_use]
    pub fn current_time(mut self, current_time: CurrentTime) -> Self {
        self.current_time = current_time;
        self
    }

    /// Sets the [`AttributeProvider`] (PIP) that resolves attributes that aren't
    /// in the request.
    #[must_use]
    pub fn attribute_provider(mut self, provider: impl AttributeProvider + 'static) -> Self {
        self.provider = Some(Arc::new(provider));
        self
    }

    /// Sets the [`ResourceHierarchy`] that resolves the children and descendants
    /// of a resource, for requests with a `scope` attribute.
    ///
    /// Without one, a request for `Children` or `Descendants` is
    /// [`Decision::Indeterminate`].
    #[must_use]
    pub fn hierarchy(mut self, hierarchy: impl ResourceHierarchy + 'static) -> Self {
        self.hierarchy = Some(Arc::new(hierarchy));
        self
    }

    /// Adds a data type that you define, for the policies, for XML and JSON
    /// requests that the [`Pdp`] parses, and for the parameters of a
    /// [`function`](PdpBuilder::function).
    ///
    /// Its identifier and the identifiers of its functions can't replace those of
    /// XACML or of another custom data type or function.
    #[must_use]
    pub fn data_type<T: CustomDataType>(mut self) -> Self {
        self.types.push(CustomType::of::<T>());
        self
    }

    /// Adds a function that you define.
    ///
    /// Its identifier can't replace that of a function of XACML or of another
    /// custom function. If it takes or returns a [`CustomDataType`], also add that
    /// with [`data_type`](PdpBuilder::data_type), in any order.
    #[must_use]
    pub fn function(mut self, function: impl CustomFunction + 'static) -> Self {
        self.functions.push(Arc::new(function));
        self
    }

    /// Loads and checks the policies.
    ///
    /// # Errors
    ///
    /// Returns a [`LoadError`] if:
    ///
    /// - There is no root, or there are several without
    ///   [`combine_roots`](PdpBuilder::combine_roots)
    /// - A document isn't valid XACML 3.0, has a DTD, or exceeds a limit
    /// - A function gets arguments of the wrong number or data type
    /// - A policy uses an unsupported feature
    /// - A policy reference can't be resolved or is circular, unless
    ///   [`broken_references`](PdpBuilder::broken_references) is
    ///   [`BrokenReferences::Indeterminate`]
    /// - A custom function or data type can't be added
    /// - The [`PolicyProvider`] returns an error, or a document that isn't the
    ///   policy it was asked for
    pub fn build(self) -> Result<Pdp, LoadError> {
        self.load()
    }

    /// Builds a `Pdp` without consuming the builder, so that
    /// [`ReloadablePdp`](crate::ReloadablePdp) can build again with the same
    /// settings.
    pub(crate) fn load(&self) -> Result<Pdp, LoadError> {
        let extensions = Arc::new(Extensions::new(&self.types, &self.functions)?);
        let limits = self.limits.within_the_stack();
        let given = [
            read(&self.roots, &limits, PolicyDocument::Root)?,
            read(&self.library, &limits, PolicyDocument::Reference)?,
        ];
        let [mut roots, mut library] =
            [sources(&given[0], PolicyDocument::Root), sources(&given[1], PolicyDocument::Reference)];
        // These cells don't move while more documents are added. Each document
        // can therefore borrow its text, and the loader can borrow each
        // document.
        let count = if self.policies.is_some() { provide::MOST_ASKED } else { 0 };
        let texts: Vec<_> = (0..count).map(|_| OnceCell::new()).collect();
        let documents: Vec<_> = (0..count).map(|_| OnceCell::new()).collect();
        if let Some(provider) = &self.policies {
            provide::gather(&**provider, &limits, (&texts, &documents), &mut roots, &mut library)?;
        }
        // The policy set that combines the roots counts as a document that
        // refers to each root.
        let together = 64 * roots.len();
        let documents = roots.iter().chain(&library).map(|source| source.document);
        let lengths = documents.map(|document| document.input_text().len()).chain([together]);
        let indexer = Indexer::new(self.index_from.unwrap_or(INDEXED_FROM), lengths);
        let mut loader = Loader::new(limits, self.broken, indexer, &extensions);
        for source in &library {
            loader.add(source)?;
        }
        let mut loaded = Vec::with_capacity(roots.len());
        for Source { document, from } in &roots {
            loaded.push(loader.document(document).map_err(|error| error.within(from.clone()))?);
        }
        loader.load_library()?;
        let root = match (loaded.len(), self.combining) {
            (1, _) => loaded.remove(0).node,
            (0, _) => return Err(LoadError::new(LoadErrorKind::Syntax, "no policy was given")),
            (_, None) => {
                return Err(LoadError::new(LoadErrorKind::Syntax, "several policies and no way to combine them"));
            }
            (_, Some(combining)) => {
                loader.indexer.enter(together);
                combined_root(combining, loaded, &mut loader.indexer)
            }
        };
        let mut table = loader.finish();
        if self.current_time == CurrentTime::System {
            table.use_the_clock_alone();
        }
        Ok(Pdp {
            root,
            table: table.into(),
            request_limits: self.request_limits,
            budget: self.budget.unwrap_or(DEFAULT_BUDGET),
            plain_bags: self.plain_bags,
            provider: self.provider.clone(),
            hierarchy: self.hierarchy.clone(),
            extensions,
        })
    }
}

fn read<'t>(
    texts: &'t [String],
    limits: &Limits,
    which: fn(usize) -> PolicyDocument,
) -> Result<Vec<Document<'t>>, LoadError> {
    let numbered = texts.iter().zip(1..);
    numbered.map(|(text, number)| parse(text, limits).map_err(|error| error.within(which(number)))).collect()
}

fn sources<'d>(documents: &'d [Document<'d>], which: fn(usize) -> PolicyDocument) -> Vec<Source<'d>> {
    documents.iter().zip(1..).map(|(document, number)| Source { document, from: which(number) }).collect()
}

/// Combines several roots into one policy set, as the PDP must answer like a
/// single policy set (core spec 7.17).
fn combined_root(combining: Combining, loaded: Vec<Loaded>, indexer: &mut Indexer) -> PolicyNode {
    let name = PolicyName { is_set: true, id: "urn:xacml-rust:roots".into(), version: "1.0".into() };
    let (children, outlooks): (Vec<_>, Vec<_>) = loaded.into_iter().map(|one| (one.node, one.outlook)).unzip();
    let (target, duties) = (Vec::new(), Vec::new());
    let mut set = PolicySet { name: name.into(), target, combining, children, duties, index: None };
    // This policy set has no text whose length could be a limit.
    indexer.set(&mut set, &outlooks, usize::MAX);
    PolicyNode::Set(set.into())
}

/// A policy decision point (PDP) with a fixed set of policies.
///
/// Threads can share one `Pdp`. To change policies at runtime, use a
/// [`ReloadablePdp`](crate::ReloadablePdp).
///
/// # Examples
///
/// ```
/// use xacml_rust::{Decision, Pdp, Request, Value, category};
///
/// let pdp = Pdp::builder()
///     .root(include_str!("../tests/data/team.xml"))
///     .build()?;
/// let request = Request::new()
///     .with(category::SUBJECT, "urn:example:team", [Value::string("payments")])
///     .with(category::ACTION, "urn:oasis:names:tc:xacml:1.0:action:action-id", [Value::string("read")]);
/// let outcome = pdp.decide(&request)?;
/// assert_eq!(outcome.decision, Decision::Permit);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Pdp {
    pub(crate) root: PolicyNode,
    pub(crate) table: Arc<AttributeTable>,
    request_limits: Limits,
    budget: u64,
    plain_bags: bool,
    provider: Option<Arc<dyn AttributeProvider>>,
    hierarchy: Option<Arc<dyn ResourceHierarchy>>,
    extensions: Arc<Extensions>,
}

impl Pdp {
    /// Creates a [`PdpBuilder`] with the default settings and no policies.
    pub fn builder() -> PdpBuilder {
        PdpBuilder::default()
    }

    /// Returns another `Pdp` that shares the same policies without copying
    /// them.
    pub(crate) fn share(&self) -> Pdp {
        Pdp {
            root: self.root.clone(),
            table: self.table.clone(),
            request_limits: self.request_limits,
            budget: self.budget,
            plain_bags: self.plain_bags,
            provider: self.provider.clone(),
            hierarchy: self.hierarchy.clone(),
            extensions: self.extensions.clone(),
        }
    }

    /// Returns the limits for XML and JSON requests, to pass to
    /// [`Request::from_xml`] or `Request::from_json`.
    pub fn request_limits(&self) -> &Limits {
        &self.request_limits
    }

    /// Parses a `<Request>` document, whose values can have the
    /// [data types you added](PdpBuilder::data_type).
    ///
    /// It applies [`request_limits`](PdpBuilder::request_limits). Without custom
    /// data types, it's the same as [`Request::from_xml`] with those limits.
    ///
    /// # Errors
    ///
    /// Returns the [`Status`] for an `Indeterminate` result if the document isn't
    /// a valid request, has a DTD, or exceeds a limit.
    pub fn request_from_xml(&self, request: &str) -> Result<Request, Status> {
        Request::read(request, &self.request_limits, &self.extensions.types)
    }

    /// Parses a request in the format of the
    /// [JSON Profile](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html),
    /// whose values can have the [data types you added](PdpBuilder::data_type).
    /// It needs the feature `json`.
    ///
    /// Such a value is a string in the type's text form, and its `DataType` is
    /// the identifier. It applies [`request_limits`](PdpBuilder::request_limits).
    ///
    /// # Errors
    ///
    /// Returns the [`Status`] for an `Indeterminate` result, as
    /// [`Request::from_json`] does.
    #[cfg(feature = "json")]
    pub fn request_from_json(&self, request: &str) -> Result<Request, Status> {
        Request::read_json(request, &self.request_limits, &self.extensions.types)
    }

    /// Like [`testing::compare_with_json`](crate::testing::compare_with_json),
    /// with the data types and limits of this PDP.
    #[cfg(all(feature = "json", feature = "testing"))]
    #[allow(clippy::missing_errors_doc, reason = "for tests")]
    pub fn compare_with_json(&self, xml: &str, choice: u64) -> Result<Option<String>, String> {
        crate::testing::compare_requests(xml, &self.request_limits, &self.extensions.types, choice)
    }

    /// Parses a `<Request>` document without the fast path, for tests.
    #[cfg(feature = "testing")]
    pub fn request_from_xml_whole(&self, request: &str) -> Result<Request, Status> {
        Request::read_whole(request, &self.request_limits, &self.extensions.types)
    }

    /// Evaluates a request for one decision.
    ///
    /// Grant access only for [`Decision::Permit`], and only if you can enforce
    /// every obligation in [`Outcome::obligations`]. If you don't enforce
    /// obligations, check [`Outcome::is_unconditional_permit`].
    ///
    /// Returns [`Decision::Indeterminate`] if the request asks for more than one
    /// decision. Use [`Pdp::respond`] for a request that:
    ///
    /// - Repeats an attribute category
    /// - Has `<MultiRequests>` or a `multiple:content-selector` attribute
    /// - Has a `scope` attribute other than `Immediate`
    ///
    /// These are also `Indeterminate` with `CombinedDecision="true"`. For a request
    /// for one decision, `CombinedDecision="true"` has the same effect as in
    /// [`Pdp::respond`]: the result has no attributes, and is `Indeterminate` if
    /// the decision has obligations or advice.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExceeded`] if the evaluation exceeds the step limit. Deny
    /// access.
    pub fn decide(&self, request: &Request) -> Result<Outcome, BudgetExceeded> {
        if !multiple::asks_for_one(request) {
            return Ok(Outcome::indeterminate(Status::syntax("the request asks for more than one decision")));
        }
        let groups: Vec<Part<'_>> = request.groups.iter().map(Part::whole).collect();
        let outcome = self.decide_groups(&groups, request, &Call::default(), &self.new_budget(), None)?;
        if !request.combined_decision {
            return Ok(outcome);
        }
        let mut combined = Combined::new();
        combined.add(outcome);
        Ok(combined.outcome())
    }

    /// Evaluates a request for one or more decisions, as defined in the
    /// [Multiple Decision Profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html).
    ///
    /// Returns one [`Outcome`] for each decision, in the order of the request. An
    /// error in one part of the request makes only the results of that part
    /// [`Decision::Indeterminate`]. One call makes at most 1,000 decisions, which
    /// share one step limit.
    ///
    /// If [`Request::combined_decision`] is `true`, there is one [`Outcome`] for
    /// all decisions, also if the request asks for only one:
    ///
    /// | Decisions | Combined decision |
    /// |---|---|
    /// | Any has obligations or advice | `Indeterminate` |
    /// | All are `Permit`, all are `Deny`, or all are `NotApplicable` | The same |
    /// | All are `Indeterminate` | `Indeterminate` |
    /// | They differ | `Indeterminate` |
    ///
    /// For `Indeterminate`, the status code is always
    /// [`StatusCode::ProcessingError`](crate::StatusCode::ProcessingError).
    /// [`Outcome::attributes`] is empty, [`Outcome::policies`] lists the policies
    /// that applied to any of the decisions, and [`Outcome::steps`] is the total.
    ///
    /// The client that writes the request chooses how many decisions it asks for.
    /// If you expect one, use [`Pdp::decide`] or [`Response::single`], not the
    /// first result.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExceeded`] if the call exceeds the step limit. Decisions
    /// that were already made aren't returned.
    pub fn respond(&self, request: &Request) -> Result<Response, BudgetExceeded> {
        self.respond_to(request, |_, _| {})
    }

    /// Like [`Pdp::respond`], and calls `observe` with each result and what it's
    /// about, such as for an audit log.
    ///
    /// The arguments of `observe` are an [`Outcome`] of the response, and the
    /// individual requests that it's the decision for. That's one request, or
    /// all of them with [`Request::combined_decision`].
    ///
    /// An [`IndividualRequest`] has the attributes that the request names, and not the
    /// `<Content>` of a category.
    ///
    /// `observe` is called once for each result, in their order, after the last
    /// decision was made. It can't change the response. If it panics, so does this
    /// method, and there's no response.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExceeded`] if the call exceeds the step limit. `observe`
    /// isn't called then.
    ///
    /// # Examples
    ///
    /// ```
    /// use xacml_rust::{Pdp, Request, Value, category};
    ///
    /// let pdp = Pdp::builder().root(include_str!("../tests/data/team.xml")).build()?;
    /// let request = Request::new().with(category::SUBJECT, "urn:example:team", [Value::string("sales")]);
    /// let response = pdp.respond_with(&request, |outcome, requests| {
    ///     for (category, attribute) in requests.iter().flat_map(|request| request.attributes()) {
    ///         println!("{}: {category} {} {:?}", outcome.decision.name(), attribute.id, attribute.values());
    ///     }
    /// })?;
    /// assert!(!response.single()?.is_unconditional_permit());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn respond_with(
        &self,
        request: &Request,
        mut observe: impl FnMut(&Outcome, &[IndividualRequest<'_>]),
    ) -> Result<Response, BudgetExceeded> {
        self.respond_to(request, |results, split| {
            let individual: Vec<_> = split.into_iter().map(IndividualRequest).collect();
            for (index, outcome) in results.iter().enumerate() {
                let one = individual.get(index..=index).unwrap_or_default();
                observe(outcome, if request.combined_decision { &individual } else { one });
            }
        })
    }

    /// Calls `then` with the results and what the request was split into: a part for
    /// each result, or all parts for the one of a combined decision.
    fn respond_to<'r>(
        &self,
        request: &'r Request,
        then: impl FnOnce(&[Outcome], Split<'r>),
    ) -> Result<Response, BudgetExceeded> {
        let budget = self.new_budget();
        let individual = multiple::split(request, self.hierarchy.as_deref(), &budget)?;
        let now = Call::default();
        let mut combined = request.combined_decision.then(Combined::new);
        let mut results = Vec::with_capacity(if combined.is_some() { 1 } else { individual.len() });
        for groups in &individual {
            let outcome = match groups {
                Ok(groups) => {
                    let counted = (individual.len() > 1).then_some(&budget);
                    self.decide_groups(groups, request, &now, &budget, counted)?
                }
                Err(status) => Outcome::indeterminate(status.clone()),
            };
            match &mut combined {
                Some(combined) => combined.add(outcome),
                None => results.push(outcome),
            }
        }
        results.extend(combined.map(Combined::outcome));
        then(&results, individual);
        Ok(Response { results })
    }

    /// Parses a `<Request>` document and evaluates it, like [`Pdp::respond`].
    ///
    /// If the document can't be parsed or exceeds
    /// [`request_limits`](PdpBuilder::request_limits), the response has one
    /// [`Decision::Indeterminate`] result with the error in [`Outcome::status`].
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExceeded`] if the call exceeds the step limit.
    pub fn respond_to_xml(&self, request: &str) -> Result<Response, BudgetExceeded> {
        match self.request_from_xml(request) {
            Ok(request) => self.respond(&request),
            Err(status) => Ok(Response { results: vec![Outcome::indeterminate(status)] }),
        }
    }

    /// Parses a request in the format of the
    /// [JSON Profile](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html)
    /// and evaluates it, like [`Pdp::respond`]. It needs the feature `json`.
    ///
    /// If the text can't be parsed or exceeds
    /// [`request_limits`](PdpBuilder::request_limits), the response has one
    /// [`Decision::Indeterminate`] result with the error in [`Outcome::status`].
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExceeded`] if the call exceeds the step limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use xacml_rust::Pdp;
    ///
    /// let pdp = Pdp::builder().root(include_str!("../tests/data/team.xml")).build()?;
    /// let request = r#"{"Request": {
    ///     "AccessSubject": [{"Attribute": [{"AttributeId": "urn:example:team", "Value": "payments"}]}],
    ///     "Action": [{"Attribute": [{
    ///         "AttributeId": "urn:oasis:names:tc:xacml:1.0:action:action-id", "Value": "read"
    ///     }]}]
    /// }}"#;
    /// let response = pdp.respond_to_json(request)?;
    /// assert!(response.single()?.is_unconditional_permit());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "json")]
    pub fn respond_to_json(&self, request: &str) -> Result<Response, BudgetExceeded> {
        match self.request_from_json(request) {
            Ok(request) => self.respond(&request),
            Err(status) => Ok(Response { results: vec![Outcome::indeterminate(status)] }),
        }
    }

    fn new_budget(&self) -> Budget {
        let mut budget = Budget::new(self.budget);
        budget.plain_bags = self.plain_bags;
        budget
    }

    fn decide_groups(
        &self,
        groups: &[Part<'_>],
        request: &Request,
        now: &Call,
        budget: &Budget,
        counted: Option<&Budget>,
    ) -> Result<Outcome, BudgetExceeded> {
        let before = budget.used();
        let types = &self.extensions.types;
        let context = Context::new(&self.table, types, groups, self.provider.as_deref(), now, budget)?;
        let evaluator = Evaluator::new(&context, &self.extensions.functions, request.return_policy_ids);
        let verdict = match context.unknown_type {
            // This is the same result as for a document with an unknown
            // `DataType`. Otherwise, a policy that asks for the attribute with
            // the same identifier would treat it as missing.
            Some(custom) => {
                let message = format!("the request has a value of the type {custom:?}, which this PDP doesn't have");
                Verdict::Indeterminate(Extent::Both, Box::new(Status::processing(message)))
            }
            None => evaluator.node(&self.root)?,
        };
        let (policies, failed) = evaluator.finish();
        let mut outcome = match verdict {
            Verdict::Decided(effect, duties) => Outcome {
                decision: match effect {
                    Effect::Permit => Decision::Permit,
                    Effect::Deny => Decision::Deny,
                },
                status: Status::ok(),
                obligations: duties.obligations,
                advice: duties.advice,
                attributes: Vec::new(),
                policies,
                // The decision isn't "Indeterminate", so a combining algorithm
                // covered the error, if there was one.
                covered_error: failed.map(|status| *status),
                steps: 0,
            },
            Verdict::NotApplicable => {
                Outcome { decision: Decision::NotApplicable, ..Outcome::indeterminate(Status::ok()) }
            }
            // The policies that applied are also listed for `Indeterminate`
            // (core spec 5.48).
            Verdict::Indeterminate(_, status) => Outcome { policies, ..Outcome::indeterminate(*status) },
        };
        outcome.steps = budget.used() - before;
        // A combined result never has attributes (section 4 of the profile).
        if context.includes_some && !request.combined_decision {
            outcome.attributes = multiple::included(groups, &self.table, counted)?;
        }
        Ok(outcome)
    }
}
