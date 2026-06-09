module ForemanOpenscap
  class Finding < ::Log
    self.table_name = 'logs'

    belongs_to :arf_report, :class_name => 'ForemanOpenscap::ArfReport', :foreign_key => :report_id
    has_one :policy_arf_report, :class_name => 'ForemanOpenscap::PolicyArfReport',
                                :foreign_key => :arf_report_id, :primary_key => :report_id
    has_one :policy, :through => :policy_arf_report
    has_one :host, :through => :arf_report

    scoped_search :relation => :message, :on => :value, :rename => :message, :complete_value => true
    scoped_search :relation => :message, :on => :severity, :rename => :severity, :complete_value => true
    scoped_search :relation => :source, :on => :value, :rename => :rule, :complete_value => true
    scoped_search :relation => :policy, :on => :name, :rename => :policy, :complete_value => true
    scoped_search :relation => :host, :on => :name, :rename => :host, :complete_value => true
    scoped_search :on => :result, :complete_value => true

    scope :not_passed, -> { where.not(:result => 'pass') }
    scope :from_latest_reports, -> { where(:report_id => ForemanOpenscap::ArfReport.latest.reorder(nil).select(:id)) }

    def self.authorized(permission)
      from_latest_reports.not_passed.where(:report_id => ForemanOpenscap::ArfReport.authorized(permission).reorder(nil).select(:id))
    end
  end
end
