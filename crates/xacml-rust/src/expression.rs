//! Loads expressions, targets, obligations, and advice. Converts the XML to the
//! compiled form and checks every type (core spec 7.4).

use std::collections::HashMap;
use std::sync::Arc;

use roxmltree::Node;

use crate::datatype::DataType;
use crate::error::{LoadError, LoadErrorKind};
use crate::extension::Extensions;
use crate::function::{Function, HigherOrder, Scalar, Type, bag, one};
use crate::model::{
    AllOf, AnyOf, Assignment, AttributeTable, DutyExpression, Effect, Expr, Inner, Match, Selector, Source, Target,
};
use crate::names::Parts;
use crate::regexp::{Pattern, Patterns};
use crate::text::Text;
use crate::value::{Value, XPathValue};
use crate::xml::{
    Limits, Namespaces, attribute, data_type, elements, fail, label, name, only_attributes, required, required_boolean,
    syntax, text_only,
};
use crate::xpath::{Version, XPath};

/// A loaded expression with its type and the depth of its evaluation, which
/// includes the variables that it refers to.
pub(crate) struct Typed {
    pub expr: Expr,
    pub result: Type,
    pub depth: usize,
}

/// The definition of a variable before, during, and after loading. A reference
/// to a variable that is still `Loading` is circular.
enum Variable<'a, 'i> {
    Waiting(Node<'a, 'i>),
    Loading,
    Loaded { result: Type, depth: usize, expr: Option<Expr> },
}

/// Maximum number of different attributes that the policies of one load can
/// refer to. Every call allocates a place for each of them.
const MAX_SLOTS: usize = 100_000;
/// Maximum number of variables that the policies of one load can define.
const MAX_VARIABLES: usize = 1_000_000;

/// The data that all policies of one load share.
pub(crate) struct Shared<'a> {
    pub table: AttributeTable,
    pub namespaces: Namespaces<'a>,
    pub extensions: &'a Extensions,
    patterns: Patterns,
    /// The maximum number of slots, and the number of variables that can still
    /// be defined.
    pub most_slots: usize,
    pub variables_left: usize,
    pub limits: Limits,
}

impl<'a> Shared<'a> {
    pub fn new(limits: Limits, extensions: &'a Extensions) -> Self {
        let (table, namespaces, patterns) = (AttributeTable::default(), Namespaces::new(limits), Patterns::of_a_load());
        Shared { table, namespaces, extensions, patterns, most_slots: MAX_SLOTS, variables_left: MAX_VARIABLES, limits }
    }

    fn slot(
        &mut self,
        node: Node<'_, '_>,
        category: &str,
        id: &str,
        data: DataType,
        issuer: Option<&str>,
    ) -> Result<usize, LoadError> {
        let slot = self.table.slot(category, id, data, issuer);
        if slot < self.most_slots {
            return Ok(slot);
        }
        Err(fail(node, LoadErrorKind::Limit, format!("the policies name more than {MAX_SLOTS} attributes")))
    }

    /// Compiles the regular expression of a function call if the first argument
    /// is a literal. Returns `None` for other functions and arguments.
    fn pattern(
        &mut self,
        node: Node<'_, '_>,
        function: Inner,
        first: Option<&Value>,
    ) -> Result<Option<Arc<Pattern>>, LoadError> {
        match (function, first) {
            (Inner::Scalar(Scalar::RegexpMatch(_)), Some(Value::String(text))) => {
                self.patterns.load(text).map(Some).map_err(|(kind, error)| fail(node, kind, error))
            }
            _ => Ok(None),
        }
    }
}

/// Loads the parts of one policy or policy set.
pub(crate) struct ExpressionLoader<'t, 'a, 'i> {
    shared: &'t mut Shared<'a>,
    /// The XPath version declared by this policy or by a policy set around it
    /// (section 5.5).
    pub xpath: Option<Version>,
    names: HashMap<&'a str, usize>,
    variables: Vec<Variable<'a, 'i>>,
    nesting: usize,
}

fn type_error(node: Node<'_, '_>, message: impl Into<Text>) -> LoadError {
    fail(node, LoadErrorKind::Type, message)
}

/// Reads an `<AttributeValue>`, or another element with the same content.
/// `xpath` is the XPath version that is declared for the element.
pub(crate) fn literal<'a>(
    node: Node<'a, '_>,
    data: DataType,
    xpath: Option<Version>,
    namespaces: &mut Namespaces<'a>,
) -> Result<Value, LoadError> {
    let text = text_only(node)?;
    if !matches!(data, DataType::XPathExpression | DataType::X500Name) {
        return Value::parse(data, &text).map_err(|error| syntax(node, error));
    }
    let mut parts = namespaces.take_parts(node);
    let value = if data == DataType::XPathExpression {
        let category = required(node, "XPathCategory")?;
        XPathValue::new(&text, category, xpath, |prefix| namespaces.of_prefix(node, prefix), &mut parts)
            .map(|path| Value::XPathExpression(path.into()))
            .map_err(|error| fail(node, LoadErrorKind::Unsupported, error))
    } else {
        Value::read(data, &text, &mut parts).map_err(|error| syntax(node, error))
    };
    keep_parts(node, namespaces, parts)?;
    value
}

/// Returns the unused parts to `namespaces`. Fails if the document had too many
/// parts.
fn keep_parts(node: Node<'_, '_>, namespaces: &mut Namespaces<'_>, parts: Parts) -> Result<(), LoadError> {
    if parts.ran_out {
        return Err(fail(node, LoadErrorKind::Limit, "the XPaths and X.500 names have too many parts"));
    }
    namespaces.put_parts(Some(parts));
    Ok(())
}

fn attribute_value<'a>(
    node: Node<'a, '_>,
    xpath: Option<Version>,
    shared: &mut Shared<'a>,
) -> Result<Value, LoadError> {
    let data = data_type(node, &shared.extensions.types)?;
    let allowed: &[&str] =
        if data == DataType::XPathExpression { &["DataType", "XPathCategory"] } else { &["DataType"] };
    only_attributes(node, allowed)?;
    literal(node, data, xpath, &mut shared.namespaces)
}

/// Returns the function named by a `<Match>` or a `<Function>` element. It must
/// take and return single values.
fn inner_function(node: Node<'_, '_>, uri: &str, extensions: &Extensions) -> Result<Inner, LoadError> {
    match function(node, uri, extensions)? {
        Function::Scalar(function) => Ok(Inner::Scalar(function)),
        Function::Logic(function) => Ok(Inner::Logic(function)),
        Function::XPath(function) => Ok(Inner::XPath(function)),
        Function::Custom(at) if extensions.functions[usize::from(at)].is_of_single_values() => Ok(Inner::Custom(at)),
        _ => Err(fail(
            node,
            LoadErrorKind::Unsupported,
            format!("{uri} cannot be used here: it does not take and give single values"),
        )),
    }
}

fn function(node: Node<'_, '_>, uri: &str, extensions: &Extensions) -> Result<Function, LoadError> {
    extensions
        .function(uri)
        .ok_or_else(|| fail(node, LoadErrorKind::Unsupported, format!("the function {uri:?} is not known")))
}

/// Checks that a `<Match>` or a higher-order function can call `inner` with
/// single values of these types, and returns the type of the result.
fn check_inner(
    node: Node<'_, '_>,
    inner: Inner,
    arguments: &[Type],
    extensions: &Extensions,
) -> Result<Type, LoadError> {
    let function = match inner {
        Inner::Scalar(function) => Function::Scalar(function),
        Inner::Logic(function) => Function::Logic(function),
        Inner::XPath(function) => Function::XPath(function),
        Inner::Custom(at) => Function::Custom(at),
    };
    let (parameters, result) =
        extensions.signature(function).ok_or_else(|| type_error(node, "a function with no types"))?;
    let singles: Vec<Type> = arguments.iter().map(|argument| one(argument.data)).collect();
    parameters.check(&singles).map_err(|error| type_error(node, error))?;
    Ok(result)
}

/// Checks a `<Description>`. The schema allows only text in it. An element or
/// attribute in it would have no effect, so it's an error, except for the
/// schema hints that every element can have.
pub(crate) fn description(node: Node<'_, '_>) -> Result<(), LoadError> {
    only_attributes(node, &[])?;
    text_only(node).map(drop)
}

fn first_literal(arguments: &[Expr]) -> Option<&Value> {
    match arguments.first() {
        Some(Expr::Literal(value)) => Some(value),
        _ => None,
    }
}

impl<'t, 'a, 'i> ExpressionLoader<'t, 'a, 'i> {
    pub fn new(shared: &'t mut Shared<'a>, xpath: Option<Version>) -> Self {
        ExpressionLoader { shared, xpath, names: HashMap::new(), variables: Vec::new(), nesting: 0 }
    }

    /// Declares a `<VariableDefinition>` of a policy. All variables are
    /// declared before any is loaded, because definitions can be in any order
    /// and can refer to each other.
    pub fn declare(&mut self, definition: Node<'a, 'i>) -> Result<(), LoadError> {
        only_attributes(definition, &["VariableId"])?;
        let id = required(definition, "VariableId")?;
        let [expression] = elements(definition)?[..] else {
            return Err(syntax(definition, "a <VariableDefinition> must hold one expression"));
        };
        if self.names.insert(id, self.variables.len()).is_some() {
            return Err(syntax(definition, format!("the variable {id:?} is defined twice")));
        }
        self.variables.push(Variable::Waiting(expression));
        match self.shared.variables_left.checked_sub(1) {
            Some(left) => self.shared.variables_left = left,
            None => {
                let message = format!("the policies define more than {MAX_VARIABLES} variables");
                return Err(fail(definition, LoadErrorKind::Limit, message));
            }
        }
        Ok(())
    }

    /// Loads every variable, including unused ones, so that an error in any of
    /// them is found when the policy is loaded.
    pub fn load_variables(&mut self, policy: Node<'_, '_>) -> Result<(), LoadError> {
        for index in 0..self.variables.len() {
            self.variable(policy, index)?;
        }
        Ok(())
    }

    /// Returns the expressions of the variables. Call it after the whole policy
    /// is loaded.
    pub fn take_variables(&mut self) -> Vec<Expr> {
        let variables = std::mem::take(&mut self.variables);
        variables
            .into_iter()
            .filter_map(|variable| match variable {
                Variable::Loaded { expr, .. } => expr,
                _ => None,
            })
            .collect()
    }

    fn variable(&mut self, node: Node<'_, '_>, index: usize) -> Result<(Type, usize), LoadError> {
        match std::mem::replace(&mut self.variables[index], Variable::Loading) {
            Variable::Loading => Err(syntax(node, "a variable is defined by itself")),
            Variable::Loaded { result, depth, expr } => {
                self.variables[index] = Variable::Loaded { result, depth, expr };
                Ok((result, depth))
            }
            Variable::Waiting(expression) => {
                let Typed { expr, result, depth } = self.expression(expression)?;
                self.variables[index] = Variable::Loaded { result, depth, expr: Some(expr) };
                Ok((result, depth))
            }
        }
    }

    pub fn expression(&mut self, node: Node<'a, 'i>) -> Result<Typed, LoadError> {
        self.nesting += 1;
        let limit = self.shared.limits.expression_depth;
        let too_deep = || fail(node, LoadErrorKind::Limit, format!("an expression deeper than {limit}"));
        if self.nesting > limit {
            return Err(too_deep());
        }
        let typed = match name(node)? {
            "AttributeValue" => {
                let value = attribute_value(node, self.xpath, self.shared)?;
                Typed { result: one(value.data_type()), expr: Expr::Literal(value), depth: 1 }
            }
            "AttributeDesignator" | "AttributeSelector" => {
                let (source, data) = self.source(node)?;
                Typed { expr: Expr::Request(source), result: bag(data), depth: 1 }
            }
            "VariableReference" => {
                only_attributes(node, &["VariableId"])?;
                let id = required(node, "VariableId")?;
                let index =
                    *self.names.get(id).ok_or_else(|| syntax(node, format!("the variable {id:?} is not defined")))?;
                let (result, depth) = self.variable(node, index)?;
                Typed { expr: Expr::Variable(index), result, depth: depth + 1 }
            }
            "Apply" => self.apply(node)?,
            "Function" => return Err(type_error(node, "a <Function> where a value is needed")),
            other => return Err(syntax(node, format!("<{other}> is not an expression"))),
        };
        if typed.depth > limit {
            return Err(too_deep());
        }
        self.nesting -= 1;
        Ok(typed)
    }

    fn apply(&mut self, node: Node<'a, 'i>) -> Result<Typed, LoadError> {
        only_attributes(node, &["FunctionId"])?;
        let uri = required(node, "FunctionId")?;
        let function = function(node, uri, self.shared.extensions)?;
        let mut children = elements(node)?;
        if let Some(first) = children.first()
            && name(*first)? == "Description"
        {
            description(*first)?;
            children.remove(0);
        }
        // The first argument of a higher-order function is a `<Function>`.
        let inner = match function {
            Function::HigherOrder(_) => {
                let first = children.first().copied();
                let first = first.ok_or_else(|| type_error(node, "the first argument must be a <Function>"))?;
                if name(first)? != "Function" {
                    return Err(type_error(node, "the first argument must be a <Function>"));
                }
                only_attributes(first, &["FunctionId"])?;
                children.remove(0);
                let inner = inner_function(first, required(first, "FunctionId")?, self.shared.extensions)?;
                if let Inner::XPath(_) = inner {
                    self.require_xpath(first)?;
                }
                Some(inner)
            }
            _ => None,
        };
        let mut arguments = Vec::with_capacity(children.len());
        let mut types = Vec::with_capacity(children.len());
        let mut depth = 1;
        for child in children {
            let typed = self.expression(child)?;
            depth = depth.max(typed.depth + 1);
            arguments.push(typed.expr);
            types.push(typed.result);
        }
        if let Some((parameters, result)) = self.shared.extensions.signature(function) {
            parameters.check(&types).map_err(|error| type_error(node, format!("{uri}: {error}")))?;
            let expr = match function {
                Function::Scalar(function) => {
                    let pattern = self.shared.pattern(node, Inner::Scalar(function), first_literal(&arguments))?;
                    Expr::Scalar { function, arguments, pattern }
                }
                Function::Logic(function) => Expr::Logic { function, arguments },
                Function::Bag(function, _) => Expr::Bag { function, arguments },
                Function::XPath(function) => {
                    self.require_xpath(node)?;
                    Expr::XPath { function, arguments }
                }
                Function::Custom(function) => Expr::Custom { function, arguments },
                Function::HigherOrder(_) => return Err(type_error(node, "a function with no types")),
            };
            return Ok(Typed { expr, result, depth });
        }
        let (Function::HigherOrder(function), Some(inner)) = (function, inner) else {
            return Err(type_error(node, "a function with no types"));
        };
        // The functions of XACML 2.0 allow fewer kinds of arguments than those
        // of 3.0.
        let older = uri.starts_with("urn:oasis:names:tc:xacml:1.0:");
        let fits = match function {
            HigherOrder::AnyOf | HigherOrder::AllOf => matches!(types[..], [first, second] if !first.bag && second.bag),
            HigherOrder::AnyOfAny => matches!(types[..], [first, second] if first.bag && second.bag),
            HigherOrder::Map => matches!(types[..], [argument] if argument.bag),
            _ => true,
        };
        if older && !fits {
            return Err(type_error(node, format!("{uri} does not take these arguments")));
        }
        let result = higher_order(node, function, inner, &types, self.shared.extensions)?;
        let pattern = self.shared.pattern(node, inner, first_literal(&arguments))?;
        Ok(Typed { expr: Expr::HigherOrder { function, inner, arguments, pattern }, result, depth })
    }

    fn require_xpath(&self, node: Node<'_, '_>) -> Result<(), LoadError> {
        if self.xpath.is_some() {
            return Ok(());
        }
        Err(syntax(node, "XPath is used with no <XPathVersion> declared"))
    }

    fn source(&mut self, node: Node<'a, 'i>) -> Result<(Source, DataType), LoadError> {
        let category = required(node, "Category")?;
        let data = data_type(node, &self.shared.extensions.types)?;
        let must_be_present = required_boolean(node, "MustBePresent")?;
        if !elements(node)?.is_empty() {
            return Err(syntax(node, format!("<{}> holds an element", label(node))));
        }
        if name(node)? == "AttributeDesignator" {
            only_attributes(node, &["Category", "AttributeId", "DataType", "Issuer", "MustBePresent"])?;
            let id = required(node, "AttributeId")?;
            let slot = self.shared.slot(node, category, id, data, attribute(node, "Issuer"))?;
            return Ok((Source::Attribute { slot, must_be_present }, data));
        }
        only_attributes(node, &["Category", "ContextSelectorId", "Path", "DataType", "MustBePresent"])?;
        self.require_xpath(node)?;
        // Core spec 7.3.7 doesn't define how to create values of these types
        // from a node. For custom types, it leaves this to the extension, whose
        // `parse` reads the text of the node.
        let unmakeable = [
            DataType::X500Name,
            DataType::Rfc822Name,
            DataType::IpAddress,
            DataType::DnsName,
            DataType::XPathExpression,
        ];
        if unmakeable.contains(&data) {
            let message = format!("a selector cannot give values of the type {}", data.short_name());
            return Err(fail(node, LoadErrorKind::Unsupported, message));
        }
        let namespaces = &mut self.shared.namespaces;
        let mut parts = namespaces.take_parts(node);
        let path = XPath::parse(
            required(node, "Path")?,
            self.xpath,
            &mut |prefix| namespaces.of_prefix(node, prefix),
            &mut parts,
        );
        keep_parts(node, namespaces, parts)?;
        let path = path.map_err(|error| fail(node, LoadErrorKind::Unsupported, error))?;
        let context = attribute(node, "ContextSelectorId")
            .map(|id| self.shared.slot(node, category, id, DataType::XPathExpression, None))
            .transpose()?;
        let selector = Selector { category: category.into(), path, data_type: data, must_be_present, context };
        Ok((Source::Selector(Box::new(selector)), data))
    }

    pub fn target(&mut self, node: Node<'a, 'i>) -> Result<Target, LoadError> {
        only_attributes(node, &[])?;
        named_children(node, "AnyOf")?.into_iter().map(|any_of| self.any_of(any_of)).collect()
    }

    fn any_of(&mut self, node: Node<'a, 'i>) -> Result<AnyOf, LoadError> {
        only_attributes(node, &[])?;
        some_children(node, "AllOf")?.into_iter().map(|all_of| self.all_of(all_of)).collect()
    }

    fn all_of(&mut self, node: Node<'a, 'i>) -> Result<AllOf, LoadError> {
        only_attributes(node, &[])?;
        some_children(node, "Match")?.into_iter().map(|one| self.one_match(one)).collect()
    }

    /// Loads a `<Match>` (core spec 7.6). The literal is the first argument of
    /// the function, and each value of the bag is the second.
    fn one_match(&mut self, node: Node<'a, 'i>) -> Result<Match, LoadError> {
        only_attributes(node, &["MatchId"])?;
        let children = elements(node)?;
        let [value, source] = children[..] else {
            return Err(syntax(node, "a <Match> must hold a value and a designator or selector"));
        };
        if name(value)? != "AttributeValue" || !matches!(name(source)?, "AttributeDesignator" | "AttributeSelector") {
            return Err(syntax(node, "a <Match> must hold a value and a designator or selector"));
        }
        let function = inner_function(node, required(node, "MatchId")?, self.shared.extensions)?;
        if let Inner::XPath(_) = function {
            self.require_xpath(node)?;
        }
        let literal = attribute_value(value, self.xpath, self.shared)?;
        let (source, data) = self.source(source)?;
        let result = check_inner(node, function, &[one(literal.data_type()), one(data)], self.shared.extensions)?;
        if result != one(DataType::Boolean) {
            return Err(type_error(node, "a match function that gives no truth value"));
        }
        let pattern = self.shared.pattern(node, function, Some(&literal))?;
        Ok(Match { function, literal, source, pattern })
    }

    /// Loads an `<ObligationExpressions>` or `<AdviceExpressions>` element.
    pub fn duties(&mut self, node: Node<'a, 'i>, out: &mut Vec<DutyExpression>) -> Result<(), LoadError> {
        only_attributes(node, &[])?;
        let is_obligation = name(node)? == "ObligationExpressions";
        let (child, id, on) = if is_obligation {
            ("ObligationExpression", "ObligationId", "FulfillOn")
        } else {
            ("AdviceExpression", "AdviceId", "AppliesTo")
        };
        for duty in some_children(node, child)? {
            only_attributes(duty, &[id, on])?;
            let mut assignments = Vec::new();
            for assignment in named_children(duty, "AttributeAssignmentExpression")? {
                only_attributes(assignment, &["AttributeId", "Category", "Issuer"])?;
                let [expression] = elements(assignment)?[..] else {
                    return Err(syntax(assignment, "an assignment must hold one expression"));
                };
                assignments.push(Assignment {
                    id: required(assignment, "AttributeId")?.into(),
                    category: attribute(assignment, "Category").map(Into::into),
                    issuer: attribute(assignment, "Issuer").map(Into::into),
                    value: self.expression(expression)?.expr,
                });
            }
            let on = effect(duty, on)?;
            out.push(DutyExpression { id: required(duty, id)?.into(), is_obligation, on, assignments });
        }
        Ok(())
    }
}

/// Checks the arguments of a higher-order function, and returns the type of its
/// result (core spec A.3.12).
fn higher_order(
    node: Node<'_, '_>,
    function: HigherOrder,
    inner: Inner,
    arguments: &[Type],
    extensions: &Extensions,
) -> Result<Type, LoadError> {
    let bags = arguments.iter().filter(|argument| argument.bag).count();
    let fits = match function {
        HigherOrder::AnyOf | HigherOrder::AllOf | HigherOrder::Map => bags == 1,
        HigherOrder::AnyOfAny => !arguments.is_empty(),
        HigherOrder::AllOfAny | HigherOrder::AnyOfAll | HigherOrder::AllOfAll => arguments.len() == 2 && bags == 2,
    };
    if !fits {
        let message = format!("{bags} bags among {} arguments, which this function does not take", arguments.len());
        return Err(type_error(node, message));
    }
    let result = check_inner(node, inner, arguments, extensions)?;
    if function == HigherOrder::Map {
        return Ok(bag(result.data));
    }
    if result != one(DataType::Boolean) {
        return Err(type_error(node, "a function that gives no truth value"));
    }
    Ok(result)
}

pub(crate) fn effect(node: Node<'_, '_>, attribute: &str) -> Result<Effect, LoadError> {
    match required(node, attribute)? {
        "Permit" => Ok(Effect::Permit),
        "Deny" => Ok(Effect::Deny),
        other => Err(syntax(node, format!("{attribute} is {other:?}, not Permit or Deny"))),
    }
}

/// Returns the children of an element. Fails if one has a different name.
fn named_children<'a, 'i>(node: Node<'a, 'i>, wanted: &str) -> Result<Vec<Node<'a, 'i>>, LoadError> {
    let children = elements(node)?;
    for &child in &children {
        let found = name(child)?;
        if found != wanted {
            return Err(syntax(child, format!("<{found}> where <{wanted}> is expected")));
        }
    }
    Ok(children)
}

/// Like [`named_children`], but also fails if there are no children.
fn some_children<'a, 'i>(node: Node<'a, 'i>, wanted: &str) -> Result<Vec<Node<'a, 'i>>, LoadError> {
    let children = named_children(node, wanted)?;
    if children.is_empty() {
        return Err(syntax(node, format!("<{}> with no <{wanted}>", label(node))));
    }
    Ok(children)
}
