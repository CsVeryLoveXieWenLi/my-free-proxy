//! 上游给的国家值格式很乱：有的是 ISO 代码（US），有的是全名（Libya / Dominican）。
//! 统一成两位 ISO 代码，前端下拉框才不会出现 "BR / Brazil" 混排。

const NAME_TO_CODE: &[(&str, &str)] = &[
    ("afghanistan", "AF"), ("albania", "AL"), ("algeria", "DZ"), ("angola", "AO"),
    ("argentina", "AR"), ("armenia", "AM"), ("australia", "AU"), ("austria", "AT"),
    ("azerbaijan", "AZ"), ("bahrain", "BH"), ("bangladesh", "BD"), ("belarus", "BY"),
    ("belgium", "BE"), ("bolivia", "BO"), ("bosnia", "BA"), ("bosnia and herzegovina", "BA"),
    ("botswana", "BW"), ("brazil", "BR"), ("bulgaria", "BG"), ("cambodia", "KH"),
    ("cameroon", "CM"), ("canada", "CA"), ("chile", "CL"), ("china", "CN"),
    ("colombia", "CO"), ("costa rica", "CR"), ("croatia", "HR"), ("cuba", "CU"),
    ("cyprus", "CY"), ("czech", "CZ"), ("czechia", "CZ"), ("denmark", "DK"),
    ("dominican", "DO"), ("dominican republic", "DO"), ("ecuador", "EC"), ("egypt", "EG"),
    ("el salvador", "SV"), ("estonia", "EE"), ("ethiopia", "ET"), ("finland", "FI"),
    ("france", "FR"), ("georgia", "GE"), ("germany", "DE"), ("ghana", "GH"),
    ("greece", "GR"), ("guatemala", "GT"), ("honduras", "HN"), ("hong kong", "HK"),
    ("hungary", "HU"), ("iceland", "IS"), ("india", "IN"), ("indonesia", "ID"),
    ("iran", "IR"), ("iraq", "IQ"), ("ireland", "IE"), ("israel", "IL"),
    ("italy", "IT"), ("jamaica", "JM"), ("japan", "JP"), ("jordan", "JO"),
    ("kazakhstan", "KZ"), ("kenya", "KE"), ("kuwait", "KW"), ("kyrgyzstan", "KG"),
    ("laos", "LA"), ("latvia", "LV"), ("lebanon", "LB"), ("libya", "LY"),
    ("lithuania", "LT"), ("luxembourg", "LU"), ("macau", "MO"), ("macao", "MO"),
    ("madagascar", "MG"), ("malaysia", "MY"), ("maldives", "MV"), ("malta", "MT"),
    ("mauritius", "MU"), ("mexico", "MX"), ("moldova", "MD"), ("mongolia", "MN"),
    ("montenegro", "ME"), ("morocco", "MA"), ("mozambique", "MZ"), ("myanmar", "MM"),
    ("nepal", "NP"), ("netherlands", "NL"), ("new zealand", "NZ"), ("nicaragua", "NI"),
    ("nigeria", "NG"), ("north macedonia", "MK"), ("norway", "NO"), ("oman", "OM"),
    ("pakistan", "PK"), ("palestine", "PS"), ("panama", "PA"), ("paraguay", "PY"),
    ("peru", "PE"), ("philippines", "PH"), ("poland", "PL"), ("portugal", "PT"),
    ("puerto rico", "PR"), ("qatar", "QA"), ("romania", "RO"), ("russia", "RU"),
    ("rwanda", "RW"), ("saudi arabia", "SA"), ("senegal", "SN"), ("serbia", "RS"),
    ("singapore", "SG"), ("slovakia", "SK"), ("slovenia", "SI"), ("somalia", "SO"),
    ("south africa", "ZA"), ("south korea", "KR"), ("korea", "KR"), ("spain", "ES"),
    ("sri lanka", "LK"), ("sudan", "SD"), ("sweden", "SE"), ("switzerland", "CH"),
    ("syria", "SY"), ("taiwan", "TW"), ("tanzania", "TZ"), ("thailand", "TH"),
    ("tunisia", "TN"), ("turkey", "TR"), ("turkiye", "TR"), ("uganda", "UG"),
    ("ukraine", "UA"), ("united arab emirates", "AE"), ("uae", "AE"),
    ("united kingdom", "GB"), ("uk", "GB"), ("united states", "US"), ("usa", "US"),
    ("uruguay", "UY"), ("uzbekistan", "UZ"), ("venezuela", "VE"), ("vietnam", "VN"),
    ("viet nam", "VN"), ("yemen", "YE"), ("zambia", "ZM"), ("zimbabwe", "ZW"),
];

pub fn normalize(raw: &str) -> Option<String> {
    let text = raw.trim().trim_matches(|c: char| c == '"' || c == '\'');
    if text.is_empty() || text.len() > 48 {
        return None;
    }

    let lower = text.to_lowercase();
    if let Some((_, code)) = NAME_TO_CODE.iter().find(|(name, _)| *name == lower) {
        return Some((*code).to_string());
    }

    // 已经是 2~3 位纯字母代码（US / GH）就直接用
    let letters_only = text.chars().all(|c| c.is_ascii_alphabetic());
    if letters_only && (2..=3).contains(&text.len()) {
        return Some(text.to_ascii_uppercase());
    }

    // 纯数字/符号没有意义
    if !text.chars().any(|c| c.is_ascii_alphabetic()) {
        return None;
    }

    // 认不出来的名字：保留原样，只做首字母大写
    let mut chars = text.chars();
    let head = chars.next()?;
    let tail: String = chars.as_str().to_lowercase();
    Some(format!("{}{}", head.to_uppercase(), tail))
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn maps_names_to_codes() {
        assert_eq!(normalize("Libya").as_deref(), Some("LY"));
        assert_eq!(normalize("viet nam").as_deref(), Some("VN"));
        assert_eq!(normalize("Dominican").as_deref(), Some("DO"));
        assert_eq!(normalize("United States").as_deref(), Some("US"));
    }

    #[test]
    fn keeps_codes() {
        assert_eq!(normalize("US").as_deref(), Some("US"));
        assert_eq!(normalize("de").as_deref(), Some("DE"));
    }

    #[test]
    fn drops_junk() {
        assert_eq!(normalize("  "), None);
        assert_eq!(normalize("123"), None);
    }
}
