#[cfg(test)]
mod tests {
    use crate::investigate_cmd::{list_patterns, parse_pattern};
    use pf_workflow::WorkflowPattern;

    #[test]
    fn test_parse_pattern() {
        assert!(matches!(
            parse_pattern("pipeline"),
            Ok(WorkflowPattern::Pipeline)
        ));
        assert!(matches!(
            parse_pattern("debate"),
            Ok(WorkflowPattern::Debate)
        ));
        assert!(matches!(parse_pattern("swarm"), Ok(WorkflowPattern::Swarm)));
        assert!(parse_pattern("bogus").is_err());
    }

    #[test]
    fn test_list_patterns() {
        list_patterns();
    }
}
