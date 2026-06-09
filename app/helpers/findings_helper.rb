require 'cgi'
require 'json'

module FindingsHelper
  BASH_FIX_SYSTEM = 'urn:xccdf:fix:script:sh'.freeze

  def finding_severity(finding)
    severity = finding.message.severity.to_s.downcase
    return severity if %w[high medium low].include?(severity)

    'other'
  end

  def finding_severity_label(finding)
    severity = finding_severity(finding)
    content_tag(:span, severity, :class => "label #{finding_severity_label_class(severity)}")
  end

  def finding_severity_label_class(severity)
    case severity
    when 'high'
      'label-danger'
    when 'medium'
      'label-warning'
    when 'low'
      'label-info'
    else
      'label-default'
    end
  end

  def finding_policy_link(finding)
    return _('Deleted policy') unless finding.policy

    display_link_if_authorized(finding.policy.name, hash_for_edit_policy_path(:id => finding.policy.id))
  end

  def finding_hosts_link(finding)
    count = @affected_hosts_count.fetch([finding.source_id, finding.message_id], 0)
    return count if count.zero?

    display_link_if_authorized(count, hash_for_hosts_path(:search => finding_affected_hosts_search(finding)))
  end

  def finding_affected_hosts_search(finding)
    "fails_xccdf_rule = #{finding.source.value} or others_xccdf_rule = #{finding.source.value}"
  end

  def finding_remediate_link(finding)
    if finding_remediable?(finding)
      link_to_function_if_authorized(_('Remediate'),
                                     "$('#{finding_remediation_cell_selector(finding)}').find('#openscapRemediationWizardButton').attr('data-log-id', #{finding.id}).trigger('click')",
                                     hash_for_show_log_arf_report_path(:id => finding.report_id))
    else
      link_to(_('Remediate'), '#', :class => 'disabled', :disabled => true)
    end
  end

  def finding_remediable?(finding)
    finding.arf_report.host && finding.result == 'fail' && finding.message.fixes.present?
  end

  def finding_remediation_cell_id(finding)
    "finding-remediation-#{finding.id}"
  end

  def finding_remediation_cell_selector(finding)
    "##{finding_remediation_cell_id(finding)}"
  end

  def finding_bash_fix(message)
    fixes = parsed_finding_fixes(message)
    fix = fixes.find { |candidate| finding_fix_value(candidate, :system) == BASH_FIX_SYSTEM } || fixes.first
    CGI.unescapeHTML(finding_fix_text(fix).to_s)
  end

  private

  def parsed_finding_fixes(message)
    return [] if message.fixes.blank?

    fixes = message.fixes.is_a?(String) ? JSON.parse(message.fixes) : message.fixes
    fixes.is_a?(Array) ? fixes.select { |fix| fix.is_a?(Hash) } : []
  rescue JSON::ParserError, TypeError
    []
  end

  def finding_fix_value(fix, key)
    return if fix.blank?

    fix[key.to_s] || fix[key.to_sym]
  end

  def finding_fix_text(fix)
    finding_fix_value(fix, :full_text) ||
      finding_fix_value(fix, :content) ||
      finding_fix_value(fix, :text)
  end
end
