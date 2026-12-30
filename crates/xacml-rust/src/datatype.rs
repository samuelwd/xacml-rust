//! The primitive data types of core spec A.2 and B.3.

use crate::extension::{CustomDataType, CustomType};

/// The data type of a [`Value`](crate::Value) (sections A.2 and B.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DataType {
    /// `xs:string`
    String,
    /// `xs:boolean`
    Boolean,
    /// `xs:integer`
    Integer,
    /// `xs:double`
    Double,
    /// `xs:time`
    Time,
    /// `xs:date`
    Date,
    /// `xs:dateTime`
    DateTime,
    /// `xs:anyURI`
    AnyUri,
    /// `xs:hexBinary`
    HexBinary,
    /// `xs:base64Binary`
    Base64Binary,
    /// `xs:dayTimeDuration`
    DayTimeDuration,
    /// `xs:yearMonthDuration`
    YearMonthDuration,
    /// `x500Name`: an X.500 distinguished name.
    X500Name,
    /// `rfc822Name`: an email address.
    Rfc822Name,
    /// `ipAddress`: an IPv4 or IPv6 address, with an optional mask and port
    /// range.
    IpAddress,
    /// `dnsName`: a host name, with an optional port range.
    DnsName,
    /// `xpathExpression`: an XPath expression that applies to the `<Content>` of
    /// a category.
    XPathExpression,
    /// A [`CustomDataType`]. Get it with [`DataType::of`].
    Custom(CustomType),
}

/// Each built-in type with its identifier and its short name. The functions of
/// core spec A.3 use the short name in their identifiers (`string-equal`,
/// `date-bag`).
const TYPES: [(DataType, &str, &str); 17] = {
    const fn entry(data: DataType) -> (DataType, &'static str, &'static str) {
        match data.names() {
            Ok((uri, short)) => (data, uri, short),
            Err(_) => panic!("a type of the program's own"),
        }
    }
    [
        entry(DataType::String),
        entry(DataType::Boolean),
        entry(DataType::Integer),
        entry(DataType::Double),
        entry(DataType::Time),
        entry(DataType::Date),
        entry(DataType::DateTime),
        entry(DataType::AnyUri),
        entry(DataType::HexBinary),
        entry(DataType::Base64Binary),
        entry(DataType::DayTimeDuration),
        entry(DataType::YearMonthDuration),
        entry(DataType::X500Name),
        entry(DataType::Rfc822Name),
        entry(DataType::IpAddress),
        entry(DataType::DnsName),
        entry(DataType::XPathExpression),
    ]
};

// Values and evaluation steps copy data types all the time, so a `DataType`
// must stay small.
const _: () = assert!(size_of::<DataType>() <= 4);

impl DataType {
    /// Returns the data type of a [`CustomDataType`].
    ///
    /// # Panics
    ///
    /// Panics if the program uses more than 65,536 custom data types.
    pub fn of<T: CustomDataType>() -> Self {
        DataType::Custom(CustomType::of::<T>())
    }

    /// Returns the identifier and the short name of a built-in type, or the
    /// custom type as an error.
    const fn names(self) -> Result<(&'static str, &'static str), CustomType> {
        Ok(match self {
            DataType::String => ("http://www.w3.org/2001/XMLSchema#string", "string"),
            DataType::Boolean => ("http://www.w3.org/2001/XMLSchema#boolean", "boolean"),
            DataType::Integer => ("http://www.w3.org/2001/XMLSchema#integer", "integer"),
            DataType::Double => ("http://www.w3.org/2001/XMLSchema#double", "double"),
            DataType::Time => ("http://www.w3.org/2001/XMLSchema#time", "time"),
            DataType::Date => ("http://www.w3.org/2001/XMLSchema#date", "date"),
            DataType::DateTime => ("http://www.w3.org/2001/XMLSchema#dateTime", "dateTime"),
            DataType::AnyUri => ("http://www.w3.org/2001/XMLSchema#anyURI", "anyURI"),
            DataType::HexBinary => ("http://www.w3.org/2001/XMLSchema#hexBinary", "hexBinary"),
            DataType::Base64Binary => ("http://www.w3.org/2001/XMLSchema#base64Binary", "base64Binary"),
            DataType::DayTimeDuration => ("http://www.w3.org/2001/XMLSchema#dayTimeDuration", "dayTimeDuration"),
            DataType::YearMonthDuration => ("http://www.w3.org/2001/XMLSchema#yearMonthDuration", "yearMonthDuration"),
            DataType::X500Name => ("urn:oasis:names:tc:xacml:1.0:data-type:x500Name", "x500Name"),
            DataType::Rfc822Name => ("urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name", "rfc822Name"),
            DataType::IpAddress => ("urn:oasis:names:tc:xacml:2.0:data-type:ipAddress", "ipAddress"),
            DataType::DnsName => ("urn:oasis:names:tc:xacml:2.0:data-type:dnsName", "dnsName"),
            DataType::XPathExpression => ("urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression", "xpathExpression"),
            DataType::Custom(custom) => return Err(custom),
        })
    }

    /// Returns the XACML 3.0 identifier, such as
    /// `http://www.w3.org/2001/XMLSchema#string`.
    pub fn uri(self) -> &'static str {
        self.names().map_or_else(CustomType::identifier, |names| names.0)
    }

    /// Returns the name used in function identifiers, such as `string`.
    ///
    /// For a [`CustomDataType`], it's the identifier.
    pub fn short_name(self) -> &'static str {
        self.names().map_or_else(CustomType::identifier, |names| names.1)
    }

    /// Returns the data type with this identifier, or `None` if it's unknown.
    ///
    /// The identifier must match exactly (section 7.20). The older
    /// identifiers of the two duration types (section A.4) are also accepted.
    /// A [`CustomDataType`] isn't found: it's known only to the
    /// [`Pdp`](crate::Pdp) that has it.
    pub fn from_uri(uri: &str) -> Option<Self> {
        if let Some(name) = uri.strip_prefix("http://www.w3.org/TR/2002/WD-xquery-operators-20020816#") {
            return DataType::from_short_name(name)
                .filter(|data| matches!(data, DataType::DayTimeDuration | DataType::YearMonthDuration));
        }
        TYPES.iter().find(|entry| entry.1 == uri).map(|entry| entry.0)
    }

    pub(crate) fn from_short_name(name: &str) -> Option<Self> {
        TYPES.iter().find(|entry| entry.2 == name).map(|entry| entry.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_older_name_is_known_for_the_durations_alone() {
        let old = "http://www.w3.org/TR/2002/WD-xquery-operators-20020816#";
        assert_eq!(DataType::from_uri(&format!("{old}dayTimeDuration")), Some(DataType::DayTimeDuration));
        assert_eq!(DataType::from_uri(&format!("{old}yearMonthDuration")), Some(DataType::YearMonthDuration));
        assert_eq!(DataType::from_uri(&format!("{old}string")), None);
    }

    #[test]
    fn each_built_in_type_is_found_by_its_names() {
        for entry in TYPES {
            assert_eq!(DataType::from_uri(entry.1), Some(entry.0));
            assert_eq!(DataType::from_short_name(entry.2), Some(entry.0));
        }
    }
}
