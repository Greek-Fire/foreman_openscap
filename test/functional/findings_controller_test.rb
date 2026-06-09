require 'test_plugin_helper'

class FindingsControllerTest < ActionController::TestCase
  setup do
    disable_orchestration
    User.current = users :admin
    ForemanOpenscap::ArfReport.unscoped.delete_all
    ForemanOpenscap::Policy.any_instance.stubs(:ensure_needed_puppetclasses).returns(true)
    @host = FactoryBot.create(:compliance_host)
  end

  test "should show welcome when no reports are available" do
    get :index, :session => set_session_user

    assert_response :success
    assert_template 'welcome'
    assert_includes @response.body, 'No reports available'
  end

  test "should show findings index when reports are available" do
    policy = FactoryBot.create(:policy)
    report = FactoryBot.create(:arf_report, :host_id => @host.id)
    FactoryBot.create(:policy_arf_report, :arf_report_id => report.id, :policy_id => policy.id)
    message = FactoryBot.create(:compliance_message, :value => 'Example finding',
                                                     :severity => 'high',
                                                     :description => 'Example description',
                                                     :rationale => 'Example rationale',
                                                     :fixes => '[{"system":"urn:xccdf:fix:script:sh","full_text":"echo fix"}]')
    source = FactoryBot.create(:compliance_source, :value => 'xccdf_org.example_rule')
    FactoryBot.create(:compliance_log, :report => report, :message => message, :source => source, :result => 'fail')
    host = FactoryBot.create(:compliance_host)
    report = FactoryBot.create(:arf_report, :host_id => host.id)
    FactoryBot.create(:policy_arf_report, :arf_report_id => report.id, :policy_id => policy.id)
    FactoryBot.create(:compliance_log, :report => report, :message => message, :source => source, :result => 'fail')
    message = FactoryBot.create(:compliance_message, :value => 'Not checked finding', :severity => 'medium')
    source = FactoryBot.create(:compliance_source, :value => 'xccdf_org.example_notchecked_rule')
    FactoryBot.create(:compliance_log, :report => report, :message => message, :source => source, :result => 'notchecked')

    get :index, :session => set_session_user

    assert_response :success
    assert_template 'index'
    assert_includes @response.body, 'Example finding'
    assert_includes @response.body, 'Not checked finding'
    refute_includes @response.body, '>pass<'
    assert_includes @response.body, 'finding-details-'
    assert_includes @response.body, 'Example description'
    assert_includes @response.body, 'Example rationale'
    assert_includes @response.body, 'echo fix'
    assert_includes @response.body, 'finding-remediation-'
    assert_includes @response.body, 'openscapRemediationWizardButton'
    assert_includes @response.body, policy.name
    assert_match(/>2<\/a>/, @response.body)
    assert_includes @response.body, 'Remediate'
  end

  test "should autocomplete search" do
    get :auto_complete_search, :params => { :search => 'message = ' }, :session => set_session_user

    assert_response :success
  end

  test "should sort findings by affected hosts count" do
    policy = FactoryBot.create(:policy)
    source_with_two_hosts = FactoryBot.create(:compliance_source, :value => 'xccdf_org.example_two_hosts_rule')
    source_with_one_host = FactoryBot.create(:compliance_source, :value => 'xccdf_org.example_one_host_rule')
    message = FactoryBot.create(:compliance_message, :value => 'Two host finding', :severity => 'high')
    other_message = FactoryBot.create(:compliance_message, :value => 'One host finding', :severity => 'medium')

    [@host, FactoryBot.create(:compliance_host)].each do |host|
      report = FactoryBot.create(:arf_report, :host_id => host.id)
      FactoryBot.create(:policy_arf_report, :arf_report_id => report.id, :policy_id => policy.id)
      FactoryBot.create(:compliance_log, :report => report, :message => message, :source => source_with_two_hosts, :result => 'fail')
    end

    host = FactoryBot.create(:compliance_host)
    report = FactoryBot.create(:arf_report, :host_id => host.id)
    FactoryBot.create(:policy_arf_report, :arf_report_id => report.id, :policy_id => policy.id)
    FactoryBot.create(:compliance_log, :report => report, :message => other_message, :source => source_with_one_host, :result => 'fail')

    get :index, :params => { :order => 'hosts_count DESC' }, :session => set_session_user

    assert_response :success
    assert @response.body.index('Two host finding') < @response.body.index('One host finding')
  end
end
