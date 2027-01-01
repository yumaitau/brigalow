//! AT-WEB-03: a protective marking is where the guide says it is, and nowhere that has to stay as it was written.
use super::*;
use brigalow_server::marking::Marking;

/// Asks for a spreadsheet twice, without a marking and with one. Every row has to have it, and there has to be one.
pub(crate) async fn every_row(server: &AppState, who: &(String, String), path: &str) {
    let sheet = |marking| {
        let mut state = server.clone();
        state.portal.marking = marking;
        let request = Request::builder()
            .uri(path)
            .header("cookie", &who.0)
            .body(Body::empty())
            .unwrap();
        async move {
            let response = application(state).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(bytes.to_vec()).unwrap()
        }
    };
    let (plain, marked) = (sheet(None).await, sheet(Some(Marking::Protected)).await);
    assert!(!plain.contains("PROTECTED") && !plain.contains("Protective marking"));
    assert!(
        plain.matches("\r\n").count() > 1,
        "{path} has no rows: {plain}"
    );
    // Taking the log is written in the log, so the second copy can be longer.
    let ends = marked.matches("\r\n").count();
    assert_eq!(
        marked.matches(",\"PROTECTED\"\r\n").count(),
        ends - 1,
        "{marked}"
    );
    assert_eq!(marked.matches(",\"Protective marking\"\r\n").count(), 1);
}

#[tokio::test]
async fn at_web_03_pages_and_spreadsheets_are_marked_if_somebody_chose_it() {
    let f = fixture().await;
    let org = f.orgs[0];
    let admin = role_session(&f, "mark-admin", vec![Role::OrgAdmin]).await;
    let words = "OFFICIAL: Sensitive";
    for marking in [None, Some(Marking::OfficialSensitive)] {
        let mut state = operate::people_state(&f, org);
        state.portal.marking = marking;
        let router = application(state);
        let open = |path: String| {
            let request = Request::builder()
                .uri(path)
                .header("cookie", &admin.0)
                .body(Body::empty())
                .unwrap();
            let router = router.clone();
            async move {
                let response = router.oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let bytes = response.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };
        let marked = marking.is_some();
        for page in ["", "/users", "/audit", "/keys", "/help", "/policies"] {
            let html = open(format!("/orgs/{org}{page}")).await;
            let times = html.matches(&format!(">{words}<")).count();
            assert_eq!(times, if marked { 2 } else { 0 }, "{page}");
        }
        let log = open(format!("/orgs/{org}/audit/export?format=jsonl")).await;
        assert!(!log.is_empty() && !log.contains("Protective marking") && !log.contains(words));
    }
    for sheet in ["/users/export", "/audit/export?format=csv"] {
        every_row(
            &operate::people_state(&f, org),
            &admin,
            &format!("/orgs/{org}{sheet}"),
        )
        .await;
    }
    f.store.close().await;
    f.admin.close().await;
}
