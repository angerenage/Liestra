identity_manager_include = include_directories('include')
identity_manager_protocol_dep = declare_dependency(include_directories : identity_manager_include)

identity_manager_client = static_library('identity_manager_client',
	sources : files('lib/identity_manager.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_runtime_inc, identity_manager_include],
	pic : false,
	install : false,
)

identity_manager_dep = declare_dependency(
	include_directories : identity_manager_include,
	link_with : identity_manager_client,
)

identity_manager_elf = executable('identity_manager.elf',
	sources : files('src/main.c', 'src/server.c', 'src/policy.c', 'src/configuration.c', 'src/configuration_file.c'),
	c_args : userspace_c_args,
	include_directories : userspace_inc,
	dependencies : [context_manager_dep, session_manager_dep, userspace_yaml_dep, registry_publication_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += identity_manager_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'identity_manager_client',
		'sources': files('test/client.c', 'lib/identity_manager.c'),
		'include_directories': [include_directories('../../include'), identity_manager_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'identity_manager',
		'sources': files('test/identity.c', 'src/policy.c', 'src/configuration.c', 'src/server.c'),
		'include_directories': [include_directories('../../include', 'src')],
		'dependencies': [context_manager_protocol_dep, session_manager_protocol_dep],
		'c_args': ['-DBOOT_IDENTITIES_PATH="@0@"'.format(meson.project_source_root() / 'userspace/config/boot_identities.yaml')],
		'link_target': 'libyaml',
		'suites': ['unit', 'userspace'],
	}]
endif
