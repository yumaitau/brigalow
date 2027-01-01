//! AT-WEB-03: a protective marking is where the guide says it is, and nowhere that has to stay as it was written.
use super::*;
use brigalow_server::marking::Marking;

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
        for page in ["", "/users", "/audit", "/keys", "/help", "/signed"] {
            let html = open(format!("/orgs/{org}{page}")).await;
            let times = html.matches(&format!(">{words}<")).count();
            assert_eq!(times, if marked { 2 } else { 0 }, "{page}");
        }
        for sheet in [
            "/users/export",
            "/audit/export?format=csv",
            "/signed/export",
        ] {
            let text = open(format!("/orgs/{org}{sheet}")).await;
            let (first, rest) = text.split_once("\r\n").unwrap();
            assert_eq!(
                first.ends_with(",\"Protective marking\""),
                marked,
                "{sheet}"
            );
            let said = |row: &str| row.ends_with(&format!(",\"{words}\""));
            assert!(
                rest.lines().all(|row| said(row) == marked),
                "{sheet}: {rest}"
            );
            // There's at least one person, and the log says that somebody took the list.
            assert!(!rest.is_empty() || sheet == "/signed/export", "{sheet}");
        }
        let log = open(format!("/orgs/{org}/audit/export?format=jsonl")).await;
        assert!(!log.is_empty() && !log.contains("Protective marking") && !log.contains(words));
    }
    f.store.close().await;
    f.admin.close().await;
}
