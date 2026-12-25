device_manager_include = include_directories('include')

device_client = static_library('device_client',
	sources : files('lib/device.c', 'lib/manager.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_inc, device_manager_include],
	pic : false,
	install : false,
)

device_manager_dep = declare_dependency(
	include_directories : device_manager_include,
	link_with : device_client,
)

device_manager_src = files(
	'src/admin.c',
	'src/bootstrap.c',
	'src/device.c',
	'src/driver.c',
	'src/group_context.c',
	'src/main.c',
	'src/server.c',
	'src/source.c',
	'src/supervisor.c',
)

device_manager_elf = executable('device_manager.elf',
	sources : device_manager_src,
	c_args : userspace_c_args,
	include_directories : [userspace_inc, device_manager_include],
	dependencies : [userspace_yaml_dep, loader_dep, vfs_dep, registry_publication_dep, identity_manager_dep, context_manager_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += device_manager_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'device_manager_group_contexts',
		'sources': files('test/group_contexts.c', 'src/group_context.c'),
		'include_directories': [device_manager_include],
		'dependencies': [identity_manager_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'device_manager_catalog',
		'sources': files(
			'test/catalog.c',
			'src/device.c',
			'src/driver.c'
		),
		'include_directories': [device_manager_include],
		'dependencies': [vfs_protocol_dep, test_display_mock_dep],
		'link_target': 'libyaml',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'device_manager_admin',
		'sources': files('test/admin.c', 'src/admin.c'),
		'include_directories': [device_manager_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	},
	{
		'name': 'device_manager_state',
		'sources': files(
			'test/state.c',
			'src/device.c',
		),
		'include_directories': [device_manager_include],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
