vfs_elf = executable('vfs.elf',
	sources : files(
		'src/main.c',
		'src/server.c',
		'src/identity.c',
		'src/identity_bind.c'
	),
	c_args : userspace_c_args,
	include_directories : userspace_inc,
	dependencies : [vfs_dep, context_manager_dep, identity_manager_dep, registry_publication_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += vfs_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'vfs_identity',
		'sources': files('test/identity.c', 'src/identity_bind.c'),
		'include_directories': [include_directories('../../include', 'src')],
		'dependencies': [identity_manager_protocol_dep],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
