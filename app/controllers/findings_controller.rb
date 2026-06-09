class FindingsController < ApplicationController
  include Foreman::Controller::AutoCompleteSearch

  HOSTS_COUNT_ORDER = /\Ahosts_count(?:\s+(ASC|DESC))?\z/i.freeze
  HOST_COUNT_REPORTS_JOIN_ALIAS = 'findings_host_count_reports'.freeze

  helper ArfReportsHelper
  helper FindingsHelper

  def model_of_controller
    ::ForemanOpenscap::Finding
  end

  def index
    @reports_available = ::ForemanOpenscap::ArfReport.authorized(:view_arf_reports).exists?
    return render :welcome unless @reports_available

    @findings_pg = findings_search_and_page.load
    finding_ids = @findings_pg.map(&:id)
    @findings = resource_base.includes(:message, :source, :policy, :arf_report => :host)
                             .where(:id => finding_ids)
                             .sort_by { |finding| finding_ids.index(finding.id) }
    @affected_hosts_count = affected_hosts_count(@findings)
  end

  private

  def findings_search_and_page
    searched_findings = resource_base.search_for(params[:search])

    unless hosts_count_order?
      return grouped_findings(searched_findings)
             .search_for(nil, :order => params[:order])
             .paginate(:page => params[:page], :per_page => params[:per_page])
    end

    findings_with_hosts_count(searched_findings).search_for(nil)
                             .reorder(Arel.sql("affected_hosts_count #{hosts_count_direction}, logs.id ASC"))
                             .paginate(:page => params[:page], :per_page => params[:per_page])
  end

  def grouped_findings(scope)
    resource_base.where(:id => representative_finding_ids(scope))
  end

  def representative_finding_ids(scope)
    scope.reorder(nil)
         .select('MIN(logs.id)')
         .group('logs.source_id, logs.message_id')
  end

  def findings_with_hosts_count(scope)
    hosts_count_join = with_host_count_reports_join(scope)
                       .where("#{HOST_COUNT_REPORTS_JOIN_ALIAS}.host_id IS NOT NULL")
                       .reorder(nil)
                       .select("logs.source_id, logs.message_id, COUNT(DISTINCT #{HOST_COUNT_REPORTS_JOIN_ALIAS}.host_id) AS affected_hosts_count")
                       .group('logs.source_id, logs.message_id')

    grouped_findings(scope)
      .joins("LEFT OUTER JOIN (#{hosts_count_join.to_sql}) affected_hosts ON affected_hosts.source_id = logs.source_id AND affected_hosts.message_id = logs.message_id")
      .select('logs.*, COALESCE(affected_hosts.affected_hosts_count, 0) AS affected_hosts_count')
  end

  def hosts_count_order?
    params[:order].to_s.match?(HOSTS_COUNT_ORDER)
  end

  def hosts_count_direction
    match = params[:order].to_s.match(HOSTS_COUNT_ORDER)
    match && match[1].to_s.casecmp('DESC').zero? ? 'DESC' : 'ASC'
  end

  def affected_hosts_count(findings)
    finding_groups = findings.map { |finding| [finding.source_id, finding.message_id] }
                             .select { |source_id, message_id| source_id && message_id }
                             .uniq
    return {} if finding_groups.empty?

    source_ids = finding_groups.map(&:first).uniq
    message_ids = finding_groups.map(&:last).uniq

    with_host_count_reports_join(resource_base.where(:source_id => source_ids, :message_id => message_ids))
      .where("#{HOST_COUNT_REPORTS_JOIN_ALIAS}.host_id IS NOT NULL")
      .reorder(nil)
      .group(:source_id, :message_id)
      .count("DISTINCT #{HOST_COUNT_REPORTS_JOIN_ALIAS}.host_id")
  end

  def with_host_count_reports_join(scope)
    scope.joins(
      "INNER JOIN reports #{HOST_COUNT_REPORTS_JOIN_ALIAS} " \
      "ON #{HOST_COUNT_REPORTS_JOIN_ALIAS}.id = logs.report_id " \
      "AND #{HOST_COUNT_REPORTS_JOIN_ALIAS}.type = 'ForemanOpenscap::ArfReport'"
    )
  end
end
