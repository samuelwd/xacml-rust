//! Retrieval of all pages of a search.

use std::fmt;
use std::time::Duration;

use super::{Client, Error, ErrorKind};
use crate::{ParseErrorCode, SearchRequest, SearchResponse, read::Path};

const DEFAULT_MAX_PAGES: usize = 1_000;
const DEFAULT_MAX_TIME: Duration = Duration::from_secs(5 * 60);

/// The pages of a search. [`Client::search_pages`] returns one.
pub struct Pages<R: SearchRequest> {
    client: Client,
    request: R,
    left: usize,
    /// The time limit for `collect`.
    pub(super) time: Duration,
    done: bool,
    /// The results of the previous page.
    previous: Option<Vec<R::Item>>,
}

impl<R: SearchRequest> fmt::Debug for Pages<R> {
    /// Shows neither the request nor the results.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pages")
            .field("client", &self.client)
            .field("left", &self.left)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<R: SearchRequest> Pages<R> {
    pub(super) fn new(client: Client, request: R) -> Pages<R> {
        Pages {
            client,
            request,
            left: DEFAULT_MAX_PAGES,
            time: DEFAULT_MAX_TIME,
            done: false,
            previous: None,
        }
    }

    /// Sets the maximum number of pages to request. If the search has more, the
    /// result is [`ErrorKind::TooManyResults`]. Default: 1,000.
    #[must_use]
    pub fn with_max_pages(mut self, max: usize) -> Pages<R> {
        self.left = max;
        self
    }

    /// Sets the time limit of [`collect`](Self::collect) for all pages
    /// together. If the limit is exceeded, the result is
    /// [`ErrorKind::Timeout`]. Default: 5 minutes.
    ///
    /// [`next`](Self::next) has no such limit, because your code controls the
    /// time between two calls. The client's timeout applies to each page.
    #[must_use]
    pub fn with_max_time(mut self, max: Duration) -> Pages<R> {
        self.time = max;
        self
    }

    /// Returns the next page, or `None` after the last page.
    ///
    /// After an error, the next call requests the same page again, unless the
    /// maximum number of pages is reached. So `None` always means that you have
    /// received every page.
    pub async fn next(&mut self) -> Result<Option<SearchResponse<R::Item>>, Error> {
        if !self.more()? {
            return Ok(None);
        }
        let page = self.client.search(&self.request).await?;
        self.turn(page).map(Some)
    }

    /// Returns whether there is another page to request.
    pub(super) fn more(&self) -> Result<bool, Error> {
        if self.done {
            Ok(false)
        } else if self.left == 0 {
            Err(Error::new(ErrorKind::TooManyResults))
        } else {
            Ok(true)
        }
    }

    /// Returns the client and the request for the next page.
    pub(super) fn call(&self) -> (Client, R) {
        (self.client.clone(), self.request.clone())
    }

    /// Changes the request to the one for the page after `page`. If this
    /// function returns an error, or a call has no response, the request stays
    /// the same.
    pub(super) fn turn(
        &mut self,
        page: SearchResponse<R::Item>,
    ) -> Result<SearchResponse<R::Item>, Error> {
        match page.next_token() {
            None => self.done = true,
            Some(next) => {
                // A PDP that stores the position itself may return the same
                // token for every page. If the results are the same too, the
                // search would probably never end, so this is an error.
                let again = self.request.page().token.as_deref() == Some(next);
                if again && self.previous.as_ref() == Some(&page.results) {
                    let page = Path::Member(&Path::Root, "page");
                    return Err(Path::Member(&page, "next_token")
                        .error(ParseErrorCode::Inconsistent)
                        .into());
                }
                self.request.page_mut().token = Some(next.to_string());
            }
        }
        self.left -= 1;
        self.previous = Some(page.results.clone());
        Ok(page)
    }

    /// Returns the results of all remaining pages. If there are more than `max`
    /// results, the error is [`ErrorKind::TooManyResults`]. If the time limit
    /// of [`with_max_time`](Self::with_max_time) is exceeded, the error is
    /// [`ErrorKind::Timeout`]. After an error, you get none of the results, not
    /// even those of the pages that arrived.
    ///
    /// The specification doesn't promise a snapshot. If entities are added or
    /// removed between two pages, a result can be missing or appear twice
    /// ([section 8.2]).
    ///
    /// [section 8.2]: https://openid.net/specs/authorization-api-1_0.html#section-8.2
    pub async fn collect(mut self, max: usize) -> Result<Vec<R::Item>, Error> {
        let time = self.time;
        let all = async {
            let mut results = Vec::new();
            while let Some(page) = self.next().await? {
                results.extend(page.results);
                if results.len() > max {
                    return Err(Error::new(ErrorKind::TooManyResults));
                }
            }
            Ok(results)
        };
        let late = |_| Error::new(ErrorKind::Timeout);
        tokio::time::timeout(time, all).await.map_err(late)?
    }
}
