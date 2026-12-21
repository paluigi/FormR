//! Excel export of a form's submissions.

use rust_xlsxwriter::{ColNum, Format, RowNum, Workbook, XlsxError};

use crate::models::{FieldType, Form, Submission};
use crate::util::{human_size, slugify, truncate};

/// Excel's per-cell character limit.
const CELL_LIMIT: usize = 32_767;

/// Longest worksheet name Excel accepts.
const SHEET_NAME_LIMIT: usize = 31;

/// Renders every submission of `form` into an `.xlsx` workbook, one row each,
/// with a column per field in form order.
pub fn export(form: &Form, submissions: &[Submission]) -> Result<Vec<u8>, XlsxError> {
    let mut workbook = Workbook::new();
    let sheet = workbook.add_worksheet().set_name(sheet_name(&form.name))?;
    let header = Format::new().set_bold();

    let mut headers: Vec<&str> = vec!["ID", "Received (UTC)", "Sender IP"];
    headers.extend(form.fields.iter().map(|field| field.label.as_str()));
    headers.extend(["Files", "Email status", "Telegram status"]);

    let widths: Vec<f64> = (0..headers.len())
        .map(|col| column_width(col, form))
        .collect();
    for (col, (name, width)) in headers.iter().zip(&widths).enumerate() {
        let col = col as ColNum;
        sheet.write_string_with_format(0, col, *name, &header)?;
        sheet.set_column_width(col, *width)?;
    }

    for (row, submission) in submissions.iter().enumerate() {
        for (col, value) in row_values(form, submission).iter().enumerate() {
            sheet.write_string(
                (row + 1) as RowNum,
                col as ColNum,
                truncate(value, CELL_LIMIT).as_ref(),
            )?;
        }
    }

    sheet.set_freeze_panes(1, 0)?;
    if !submissions.is_empty() {
        sheet.autofilter(
            0,
            0,
            submissions.len() as RowNum,
            (headers.len() - 1) as ColNum,
        )?;
    }
    workbook.save_to_buffer()
}

/// File name suggested for the download.
pub fn file_name(form: &Form) -> String {
    let slug = slugify(&form.name);
    let slug = if slug.is_empty() { "form" } else { &slug };
    format!("{slug}-submissions.xlsx")
}

fn row_values(form: &Form, submission: &Submission) -> Vec<String> {
    let mut values = vec![
        submission.id.clone(),
        submission.created_at.clone(),
        submission.sender_ip.clone().unwrap_or_default(),
    ];
    values.extend(form.fields.iter().map(|field| {
        if field.field_type == FieldType::File {
            let names: Vec<&str> = submission
                .files
                .iter()
                .filter(|file| file.field_name == field.name)
                .map(|file| file.original_name.as_str())
                .collect();
            names.join(", ")
        } else {
            submission
                .data
                .get(&field.name)
                .cloned()
                .unwrap_or_default()
        }
    }));
    values.push(
        submission
            .files
            .iter()
            .map(|file| format!("{} ({})", file.original_name, human_size(file.size_bytes)))
            .collect::<Vec<_>>()
            .join(", "),
    );
    values.push(submission.email_status.clone().unwrap_or_default());
    values.push(submission.telegram_status.clone().unwrap_or_default());
    values
}

/// Approximate character width of column `col`.
fn column_width(col: usize, form: &Form) -> f64 {
    match col {
        0 => 36.0,
        1 => 20.0,
        2 => 15.0,
        col if col < 3 + form.fields.len() => match form.fields[col - 3].field_type {
            FieldType::Textarea => 50.0,
            _ => 24.0,
        },
        _ => 22.0,
    }
}

fn sheet_name(form_name: &str) -> String {
    let slug = slugify(form_name);
    let mut name: String = if slug.is_empty() {
        "Submissions".to_owned()
    } else {
        slug.chars().take(SHEET_NAME_LIMIT).collect()
    };
    if name.ends_with('-') {
        name.pop();
    }
    name
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::models::{Field, FileMeta};

    fn sample() -> (Form, Vec<Submission>) {
        let form = Form {
            id: "abc123".into(),
            name: "Contact Us!".into(),
            fields: vec![
                Field::new("name", "Your name", FieldType::Text),
                Field::new("message", "Message", FieldType::Textarea),
                Field::new("cv", "CV", FieldType::File),
            ],
            success_message: String::new(),
            notify_emails: Vec::new(),
            notify_telegram_ids: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let submissions = vec![Submission {
            id: "11111111-1111-4111-8111-111111111111".into(),
            form_id: "abc123".into(),
            data: BTreeMap::from([
                ("name".into(), "Jane".into()),
                ("message".into(), "Hello".into()),
            ]),
            files: vec![FileMeta {
                field_name: "cv".into(),
                original_name: "cv.pdf".into(),
                s3_key: "forms/abc123/s/x_cv.pdf".into(),
                content_type: None,
                size_bytes: 1536,
            }],
            sender_ip: Some("203.0.113.7".into()),
            email_status: Some("sent".into()),
            telegram_status: Some("skipped: not configured".into()),
            created_at: "2026-12-20T10:11:12Z".into(),
        }];
        (form, submissions)
    }

    #[test]
    fn export_is_a_valid_workbook_with_the_expected_cells() {
        let (form, submissions) = sample();
        let bytes = export(&form, &submissions).expect("workbook is written");
        assert!(bytes.starts_with(b"PK"), "xlsx files are zip archives");

        let sheet = read_part(&bytes, "xl/worksheets/sheet1.xml");
        assert!(sheet.contains(r#"<c r="A1""#), "header starts at A1");
        assert!(
            sheet.contains("r=\"F2\""),
            "one data row with seven columns"
        );

        let strings = read_part(&bytes, "xl/sharedStrings.xml");
        for text in [
            "Your name",
            "Jane",
            "Hello",
            "cv.pdf (1.5 KB)",
            "skipped: not configured",
        ] {
            assert!(strings.contains(text), "missing {text:?}");
        }
    }

    #[test]
    fn file_and_sheet_names_are_safe() {
        let (form, _) = sample();
        assert_eq!(file_name(&form), "contact-us-submissions.xlsx");
        assert_eq!(sheet_name(&form.name), "contact-us");
        assert_eq!(sheet_name("///"), "Submissions");
        assert_eq!(sheet_name("通知"), "Submissions");
        let long = "a".repeat(80);
        assert_eq!(sheet_name(&long).chars().count(), SHEET_NAME_LIMIT);
    }

    /// Extracts one XML part of the workbook as text so the cells can be inspected.
    fn read_part(bytes: &[u8], name: &str) -> String {
        let mut archive =
            zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("valid zip archive");
        let mut part = archive
            .by_name(name)
            .unwrap_or_else(|_| panic!("{name} is present"));
        let mut xml = String::new();
        std::io::Read::read_to_string(&mut part, &mut xml).expect("utf-8 xml");
        xml
    }
}
